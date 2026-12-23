"""Decides about what enters the network at a port that the network policy describes.

A sender can write any address into its packets, but it cannot choose its port. So whatever is too much is stopped where it
enters. The only difficult question is who has started it: the attacked host answers, and its answers can be just as many.
The numbers of both directions often look the same. Then these rules decide, see _role:

source   Nobody sends this host enough to cause its packets, or it opens connections. This is certain.
starter  Both sides send about the same, and this one was the first. Likely, but an attacker can wait to be called.
unclear  Both sides send about the same, and the other one was the first, or it refuses what it gets.
victim   Somebody else uses its address, or the address of the host that it answers.

A victim is never blocked. If it is not certain, only the packets between these two hosts are blocked or limited, never more.
Afterwards the truth is visible: whoever only answers falls silent when the other one is stopped, and its block is removed."""
from collections import Counter, defaultdict
from dataclasses import replace
import time

from control_channel import MAX_NORMAL_PKTS_PER_S
from limits import (
    ANSWERED_SHARE, BLOCK_SECONDS, LOAD_SECONDS, MAX_BLOCKS_PER_FLOOD, MAX_ECHO_CAUSES,
    MAX_FLOODS_PER_PORT, MAX_KNOWN_USERS, MAX_REPORTED_RATE, MAX_UNANSWERED, MAX_UNCERTAIN_BLOCKS, MIN_BYTES_PER_CONFIRMATION,
    MIN_SHARE_OF_FLOOD, MIN_SYN_FLOOD, REFUSED_SHARE, REFUSING_SECONDS, SLOW_PACKETS_PER_SECOND,
    SOURCE_WINDOW_SECONDS, STATS_TIMEOUT_SECONDS, SYN_SHARE, is_group_address, say)
import switch_rules
from switch_rules import IPV4, SLOW_PRIORITY, SYN_PRIORITY


class DescribedPorts:
    """The part of the controller that judges described ports. It uses the attributes of DDoSDetectionController."""
    # flows: those that enter here. groups: of small packets, with the decision of the model like the flows
    def _judge_described(self, datapath, seen, flows, groups):
        floods = Floods(self, datapath, seen)
        for flow, decision in flows:
            reason = self._why_too_much(seen, flow, decision)
            if reason:
                is_refused = reason.startswith("The target refuses")  # Then it is no answer to anybody
                role = "source" if is_refused else self._role(seen, flow)
                if role == "source":
                    self.attackers[flow.key] = (flow.rate, self.clock)
                else:
                    self._look_for_cause(seen, flow)
                if role == "victim" or role == "unclear" and self._gets_time(flow):
                    flow.result = "ECHO"
                    floods.report(flow, "echo" if role == "victim" else "reply", reason, decision["probability"], {seen.dpid: "none"})
                else:
                    floods.block(flow, "flood", reason, decision["probability"], is_certain=role == "source")
        for flow, decision in flows:
            answers = self._suspicion(flow)
            if answers and flow.result == "ALLOW" and not flow.is_wide:
                role = self._role(seen, flow)
                if role in ("source", "starter") or role == "unclear" and not self._gets_time(flow):
                    floods.block(flow, "flood", f"Causes {round(answers)} small answers/s", decision["probability"], is_certain=role == "source")

        flows = [flow for flow, _ in flows]
        for sender, members, rate in self._syn_floods(seen, flows):
            floods.block_syn(sender, members, rate)
        for group, decision in groups:
            rest = [flow for flow in group.members if flow.result == "ALLOW"]
            if decision["action"] == "drop" and rest:
                if len(rest) < len(group.members):  # Without those that are stopped already
                    group = self._combine(seen.dpid, rest)
                    if group is None or self._ask_ai([group])[0]["action"] != "drop":
                        continue
                roles = {self._role(seen, flow) for flow in rest}
                if "unclear" not in roles or not self._is_new(("group", group.id)):
                    floods.stop(rest, f"Part of {round(group.rate)} small packets/s from one sender, spread over {len(rest)} flows",
                                decision["probability"], is_certain=roles == {"source"})
        for members, reason in self._other_sums(seen, flows):
            floods.stop(members, reason)
        self._stop_crowds(seen, floods, [flow for flow in flows if flow.result == "ALLOW" and flow.is_small and not flow.is_history
                                         and not self._confirms(seen, flow) and not self._service(flow)])

    # ---- is it too much? ----
    # The model knows only one kind of flood. These rules mostly protect fast, but normal traffic. Returns the reason.
    def _why_too_much(self, seen, flow, decision):
        place, answer = self.policy.port(seen.dpid, flow.port), self._answer(seen, flow)
        if flow.is_history or self._service(flow):  # A service has a limit for the sum of a sender, see _other_sums
            return None
        if flow.is_wide and (not flow.is_small or place.kind == "router" or self._confirms(seen, flow) or self._role(seen, flow) != "source"):
            return None  # Can be many users together. Their sum is judged with the crowds.
        refused = self._refused(seen, flow, answer)
        if self._confirms(seen, flow):
            if refused:
                return f"The target refuses {round(refused)} of these packets/s"
            if flow.rate <= MAX_NORMAL_PKTS_PER_S or self._flags((seen.dpid, flow.port)):
                return None  # Connection attempts that hide among them are found by _syn_floods
        if self._is_confirmed(seen, flow, answer):
            return None
        # All users behind a router can have one address, and each short connection has only small packets
        if place.kind == "router" and flow.key[4] == 6 and answer and answer.rate >= flow.rate / 2 and flow.rate <= MAX_NORMAL_PKTS_PER_S and not refused:
            return None  # Too many connection attempts among them are found by _syn_floods
        return decision["reason"] if decision["action"] == "drop" else None

    # The service of the policy that a flow belongs to. Whoever uses the address of another client does not get its rights.
    def _service(self, flow):
        if not self.policy.services or flow.is_wide:
            return None
        service = self.policy.service(*flow.key[2:])
        if service is None:
            return None
        if self.owners[0] != self.clock:  # Once per evaluation: the card that has used an address as its first one
            owners = {}
            for mac, (dpid, _) in list(self.homes.items()):
                known = self.known_addresses.get(dpid, {}).get(mac)
                if known:
                    owners.setdefault(next(iter(list(known)), None), mac)
            self.owners = (self.clock, owners)
        return service if self.owners[1].get(flow.key[2], flow.key[0]) == flow.key[0] else None

    # What the target sends back. A gateway with a virtual address answers with the address of its own network card, so
    # it only has to come from the same port, or also from a router.
    def _answer(self, seen, flow):
        if flow.id not in seen.answers:
            parts = [part for part in seen.towards(flow) if part.key[0] == flow.key[1] or self._is_same_place(part.key[0], flow.key[1])]
            rate = sum(part.rate for part in parts)
            seen.answers[flow.id] = replace(parts[0], rate=rate, size=sum(part.rate * part.size for part in parts) / rate) if parts else None
        return seen.answers[flow.id]

    def _is_same_place(self, mac, other):
        homes = self.homes.get(mac), self.homes.get(other)
        return None not in homes and (homes[0] == homes[1] or all(self.policy.port(*home).kind == "router" for home in homes))

    # Small packets that only confirm what the other side sends, such as those of a download
    def _confirms(self, seen, flow):
        answer = self._answer(seen, flow)
        return flow.key in seen.confirmations or bool(answer) and flow.is_small and answer.rate * answer.size >= flow.rate * MIN_BYTES_PER_CONFIRMATION

    # Where the receiver of a flow is connected. Its counters show whether it refuses packets.
    def _receiver(self, seen, flow, answer):
        return self.homes.get(flow.key[1]) or (seen.dpid, answer.port)

    # Returns True for a TCP transfer that the other side does not refuse. It may be as fast as the line allows, if it is
    # answered often enough, see _other_sums. Without the counters for TCP flags nobody knows whether the answers are
    # confirmations or refusals, so the fixed limit stays.
    def _is_confirmed(self, seen, flow, answer):
        if answer is None or flow.key[4] != 6 or flow.is_small:
            return False
        receiver = self._receiver(seen, flow, answer)
        if self._flags(receiver, STATS_TIMEOUT_SECONDS) is None:  # Another switch may not have been measured yet
            is_elsewhere = receiver[0] != seen.dpid or self.policy.port(*receiver).kind == "switch"
            return is_elsewhere and self._can(receiver[0], "TCP flags") and self._is_new(("flags", flow.id))
        refuses = self._shares(receiver[0], replace(answer, port=receiver[1]), STATS_TIMEOUT_SECONDS)[1]
        refused = answer.rate * refuses
        if refused < flow.rate * REFUSED_SHARE:
            return True
        # Many of its packets are refused, so it is a flood that hides behind a transfer. Or somebody else uses the
        # address of the sender, to have it blocked. The switch that sees this may be measured a moment later.
        return self._strangers(flow) >= refused / 2 or self._is_new(("refused", flow.id), self.flags[receiver][-1])

    # How many packets of a flow the target refuses, if that are too many to be normal: a flood that hides among the
    # confirmations of a download does not belong to any connection. Not if somebody else uses the same address.
    def _refused(self, seen, flow, answer):
        if flow.key[4] != 6 or answer is None:
            return 0
        receiver = self._receiver(seen, flow, answer)
        refused = answer.rate * self._shares(receiver[0], replace(answer, port=receiver[1]))[1] - self._opened((seen.dpid, flow.port))
        if refused < max(MIN_SYN_FLOOD, flow.rate / 10) or self._strangers(flow) >= refused / 2 \
                or self._is_new(("refused", flow.id), self.flags[receiver][-1]):
            return 0
        return refused

    # Returns False for a stream of large packets that nobody confirms. Refusals are no confirmations.
    def _is_answered(self, seen, flow):
        answer = self._answer(seen, flow)
        if answer is None:
            return False
        receiver = self._receiver(seen, flow, answer)
        return answer.rate * (1 - self._shares(receiver[0], replace(answer, port=receiver[1]))[1]) >= flow.rate * ANSWERED_SHARE

    # ---- who has started it? ----
    def _role(self, seen, flow):
        if flow.id not in seen.roles:
            seen.roles[flow.id] = self._find_role(seen, flow)
        return seen.roles[flow.id]

    def _find_role(self, seen, flow):
        caused = seen.caused(flow)
        if caused < flow.rate / 2:
            return "source"  # Nobody sends more answers than there were questions
        opens, refuses = self._shares(seen.dpid, flow)
        # Nobody answers by opening connections. But the counter is for the whole port, and somebody else may be there too.
        is_opening, is_alone = opens >= 0.5, self.policy.port(seen.dpid, flow.port).kind == "host"
        answer = self._answer(seen, flow)
        if not (is_opening and is_alone) and (caused - (answer.rate if answer else 0) >= flow.rate / 2 or self._strangers(flow) >= flow.rate / 2):
            return "victim"
        if is_opening:
            return "source"
        rate, when = self.attackers.get(flow.opposite, (0, 0))
        if self.clock - when < LOAD_SECONDS and flow.rate <= 1.5 * rate:
            return "victim"  # The other one is certainly the source, and its block does not work yet
        return "starter" if refuses < 0.5 and self._opener(flow) == flow.key[0] else "unclear"

    # A victim can be measured before the flood that it answers, on another switch. It gets a little time, but not often:
    # an attacker can try to look like a victim.
    def _gets_time(self, flow):
        name = (flow.key[0], frozenset(flow.key[2:4]))
        starts, last = self.patience.get(name, ([], 0))
        if self.clock - last > LOAD_SECONDS:
            starts = [start for start in starts if self.clock - start < BLOCK_SECONDS] + [self.clock]
        self.patience[name] = (starts, self.clock)
        return self.clock - starts[-1] < REFUSING_SECONDS and len(starts) <= MAX_ECHO_CAUSES

    # Packets per second that other network cards send with the IP address of this flow to the same target
    def _strangers(self, flow):
        rate, when = self.shared.get(flow.key, (0, 0))
        return rate if self.clock - when < LOAD_SECONDS else 0

    def _note_shared_addresses(self, seen):
        for flows in seen.receivers.values():
            if len({flow.key[0] for flow in flows}) == 1:
                continue
            for flow in flows:
                if self.homes.get(flow.key[1], (seen.dpid,))[0] == seen.dpid:  # Only the switch of the target sees all of them
                    self.shared[flow.key] = (sum(other.rate for other in flows if other.key[1] == flow.key[1] and other.key[0] != flow.key[0]
                                                 and not self._is_same_place(other.key[0], flow.key[0])), self.clock)

    # The model does not know floods with content. But the target answers them with small packets, and those are found. So
    # the flows that cause them are suspected. They may have entered at another switch, which then decides with all it sees.
    def _look_for_cause(self, seen, answer):
        causes = seen.towards(answer)
        replies = answer.rate * (1 - self._shares(seen.dpid, answer)[0])  # Connection attempts are no answers
        if replies * MIN_BYTES_PER_CONFIRMATION <= sum(flow.rate * flow.size for flow in causes):
            return  # These are only the confirmations of a transfer
        strangers = [flow for flow in causes if flow.key[0] != answer.key[1] and not self._is_same_place(flow.key[0], answer.key[1])]
        # Nobody has a reason to use the address of somebody else, so already a small share of a stranger is too much. If
        # the owner sends too much as well, that is visible as soon as the strangers are stopped.
        if sum(flow.rate for flow in strangers) >= answer.rate / 10:
            causes = strangers
        for flow in causes:
            if flow.rate >= answer.rate / 10:
                self.suspects[flow.key] = (answer.rate, flow.rate, self.clock)

    # Returns how many answers a flow seems to cause
    def _suspicion(self, flow):
        answers, rate, when = self.suspects.get(flow.key, (0, 0, 0))
        # It must still be going on. The end of an answer to a flood that has just been stopped looks different.
        return answers if self.clock - when < LOAD_SECONDS and flow.rate >= rate / 2 else 0

    # ---- sums ----
    # Whoever is behind a port, as exactly as the port allows: the sender can choose its addresses.
    def _sender(self, dpid, flow):
        kind = self.policy.port(dpid, flow.port).kind
        return {"host": (flow.port,), "router": (flow.port, flow.key[0], flow.key[2])}.get(kind, (flow.port, flow.key[0]))

    # The attacked host. Behind a router there are many, which only have different IP addresses.
    def _target(self, flow):
        home = self.homes.get(flow.key[1])
        return flow.key[1] if home and self.policy.port(*home).kind != "router" or flow.is_wide else flow.key[3]

    # The small packets that one sender spreads over several flows to one target are rated like a single flow.
    def _groups(self, seen, flows):
        members = defaultdict(list)
        for flow in flows:
            if flow.is_small and not flow.is_history and not self._confirms(seen, flow) and not self._service(flow) and self._role(seen, flow) != "victim":
                members[(self._sender(seen.dpid, flow), self._target(flow))].append(flow)
        return [group for group in (self._combine(seen.dpid, flows) for flows in members.values()) if group]

    def _combine(self, dpid, flows):
        if len(flows) < 2:
            return None
        rate = sum(flow.rate for flow in flows)
        first = max(flows, key=lambda flow: flow.rate)
        # The same name every time, also if the flows change
        name = f"{dpid}:{'/'.join(map(str, self._sender(dpid, first)))}-{self._target(first)}"
        return replace(first, id=name, rate=rate, size=sum(flow.rate * flow.size for flow in flows) / rate, members=flows)

    # Sums that the model does not know: a service of the policy, large packets that nobody answers, and one host that
    # sends to many targets behind a router. Yields the flows and the reason. All of them are certain.
    def _other_sums(self, seen, flows):
        services, streams, routers = defaultdict(list), defaultdict(list), defaultdict(list)
        for flow in flows:
            place, service = self.policy.port(seen.dpid, flow.port), self._service(flow)
            if flow.result != "ALLOW" or flow.is_wide or flow.is_history or is_group_address(flow.key[1]):
                continue
            sender, protocol = self._sender(seen.dpid, flow), flow.key[4]
            is_source = self._role(seen, flow) == "source"
            if service and (flow.key[3] == str(service.address) or is_source):
                services[(sender, service)].append(flow)
            is_stream = not flow.is_small and protocol and not (service and protocol != 6) and not self._is_answered(seen, flow)
            if is_stream:
                streams[(sender, self._target(flow), protocol)].append(flow)
            is_loose = flow.is_small and is_source and not self._confirms(seen, flow)
            if place.kind == "host" and self._target(flow) != flow.key[1] and not service and (is_stream or is_loose):
                routers[(sender, flow.key[1])].append(flow)
        for (_, service), members in services.items():
            rate = sum(flow.rate for flow in members)
            if rate > service.max_packets_per_second:
                yield members, f"{round(rate)} packets/s, above the limit of the service {service.name}"
        for (sender, target, protocol), members in streams.items():
            rate = sum(flow.rate for flow in members if flow.result == "ALLOW")
            # The answers of the first second may not have arrived yet
            if rate > MAX_UNANSWERED.get(protocol, MAX_UNANSWERED[17]) and not self._is_new(("answer", seen.dpid, sender, target, protocol)):
                yield members, f"Nobody answers these {round(rate)} packets/s"
        for (sender, target), members in routers.items():
            rate = sum(flow.rate for flow in members if flow.result == "ALLOW")
            if rate > MAX_NORMAL_PKTS_PER_S and not self._is_new(("router", seen.dpid, sender, target)):
                yield members, f"{round(rate)} packets/s that nobody answers, to {len(members)} addresses behind a router"

    # Many hosts can flood one target together while each of them stays below every limit. All small packets in the whole
    # network are added up, each at the port where it enters. The strongest port is stopped first, and not the strongest
    # network card: a sender can invent cards, but not ports. So slow normal clients of the target keep their connection.
    def _stop_crowds(self, seen, floods, flows):
        here = defaultdict(lambda: defaultdict(list))
        for flow in flows:
            if self._role(seen, flow) in ("source", "starter"):
                here[self._target(flow)][self._sender(seen.dpid, flow)].append(flow)
        self.loads[seen.dpid] = (self.clock, {target: {sender: sum(flow.rate for flow in members) for sender, members in senders.items()}
                                              for target, senders in here.items()})
        current = [(switch, targets) for switch, (when, targets) in list(self.loads.items()) if self.clock - when <= LOAD_SECONDS]
        for target, senders in here.items():
            rates = {(switch, sender): rate for switch, targets in current for sender, rate in targets.get(target, {}).items()}
            total = rest = sum(rates.values())
            if total <= MAX_NORMAL_PKTS_PER_S:
                continue
            ports = Counter()
            for (switch, sender), rate in rates.items():
                ports[switch, sender[0]] += rate
            stopped = defaultdict(list)
            for switch, sender in sorted(rates, key=lambda who: (ports[who[0], who[1][0]], rates[who]), reverse=True):
                if rest <= MAX_NORMAL_PKTS_PER_S:
                    break
                rest -= rates[(switch, sender)]
                if switch == seen.dpid:  # The others are stopped when their switch is measured
                    stopped[sender[0]] += senders[sender]
            for members in stopped.values():
                floods.stop(members, f"Part of {round(total)} small packets/s from several sources to {members[0].key[3] or members[0].key[1]}",
                            is_certain=all(self._role(seen, flow) == "source" for flow in members), is_crowd=True)

    # ---- floods of TCP connection attempts ----
    # The model finds them only if they are very fast. But a client that really works sends more than these packets.
    # The counter is for the whole port. Yields the flow that explains most of it, or None, and all flows that can be a part.
    def _syn_floods(self, seen, flows):
        for port in {flow.port for flow in flows}:
            place, flags = self.policy.port(seen.dpid, port), self._flags((seen.dpid, port))
            if not flags or flags[0] <= MIN_SYN_FLOOD:
                continue
            tcp = [flow for flow in flows if flow.port == port and flow.key[4] in (6, None)]
            # Refusals do not count: the system of an attacker refuses every answer to its forged attempts
            others = sum(flow.rate for flow in tcp) - flags[1]
            if flags[0] <= place.new_connections and flags[0] < SYN_SHARE * others:
                continue
            if sum(flow.rate for flow in tcp if flow.result == "DROP") >= flags[0] / 2:
                continue  # Blocked already
            free = [flow for flow in tcp if flow.result == "ALLOW"]

            def unexplained(flow):  # Packets that do not confirm anything
                answer = self._answer(seen, flow)
                rest = flow.rate - (answer.rate * answer.size / MIN_BYTES_PER_CONFIRMATION if answer else 0)
                return rest if flow.is_small else rest / 100
            # At other ports than those of one host, somebody else can have sent them. The confirmations of a download are
            # many as well, so they do not make its receiver the one who opens connections.
            large = [flow for flow in free if not flow.is_wide and (flow.rate if place.kind == "host" else unexplained(flow)) >= flags[0] / 2]
            if free:
                yield max(large, key=unexplained, default=None), free, flags[0]

    # ---- limits for a whole port ----
    # The rules that can limit this flow: everything from the port of a host or from a network card, or the way to one target
    def _slow_names(self, dpid, flow):
        kind, to_target = self.policy.port(dpid, flow.port).kind, ("slow", flow.port, self._target(flow))
        return {"host": [("slow", flow.port)], "shared": [("slow", flow.port, "card", flow.key[0]), to_target]}.get(kind, [to_target])

    # The same, only between two network cards
    @staticmethod
    def _pair_name(flow):
        return ("slow", flow.port, "pair", *flow.key[:2])

    # Flows that are limited already. They still look like a flood, because the switch also counts the packets that the
    # limit drops. Known users are not limited.
    def _is_slowed(self, limits, dpid, flow):
        return any(flow.key not in limits[name].free for name in (*self._slow_names(dpid, flow), self._pair_name(flow)) if name in limits)

    # Several floods from one port within a minute: somebody changes the addresses, so that no block fits for long.
    # At a shared port, one network card is limited first. Only if many cards take part, the way to the target is. Several
    # floods at the same time count once there, because each of them is blocked, and the limit would affect others too.
    # is_certain: who has started the flood. If not, only the way between these two network cards is limited.
    def _note_flood(self, floods, flow, is_certain=True):
        kind = self.policy.port(floods.dpid, flow.port).kind
        for name in self._slow_names(floods.dpid, flow) if is_certain else [self._pair_name(flow)]:
            notes = [note for note in self.floods.get((floods.dpid, *name), ([], 0))[0] if self.clock - note[0] < BLOCK_SECONDS]
            notes.append((self.clock, flow.key[0]))
            self.floods[(floods.dpid, *name)] = (notes, self.clock)
            if is_certain and kind == "host" or "card" in name:
                count = len(notes)
            elif not is_certain:
                count = len({when for when, _ in notes})
            else:
                count = min(len({when for when, _ in notes}), len({mac for _, mac in notes}) if kind == "shared" else len(notes))
            if count >= MAX_FLOODS_PER_PORT:
                floods.slow_down(flow, f"{len(notes)} floods within {BLOCK_SECONDS} seconds, with different addresses", name)


class Floods:
    """What is done about the floods of one measurement."""
    def __init__(self, controller, datapath, seen):
        self.controller, self.datapath, self.seen, self.dpid = controller, datapath, seen, datapath.id

    def report(self, flow, kind, reason, probability=None, states=(), rate=None):
        controller, (src_mac, src_ip, dst_ip, _) = self.controller, flow.rule
        event = controller._event(kind, flow.rule, states, src_mac=src_mac, src_ip=src_ip, dst_ip=dst_ip,
                                  rate=min(round(rate or flow.rate), MAX_REPORTED_RATE), reason=reason, probability=probability,
                                  decision_ms=round((time.monotonic() - controller.clock) * 1000, 1))
        controller._report(event)
        return event

    # Blocks the packets of one flow. is_certain: its sender has surely started it, so this counts as a flood of the port.
    def block(self, flow, kind, reason, probability=None, is_certain=True, is_part=False, only_syn=False, rate=None):
        controller, place = self.controller, self.controller.policy.port(self.dpid, flow.port)
        flow.result = "DROP"
        if flow.is_wide:
            if is_certain:
                self.slow_down(flow, reason)
            return
        # Many users can share the address behind a router. If the flood only opens connections, the others keep theirs.
        only_syn = only_syn or place.kind == "router" and controller._shares(self.dpid, flow)[0] >= 0.5
        if controller._was_just_blocked(self.dpid, flow):
            # The packets from before a block do not make a second incident of another kind, and need no second block
            if (kind, flow.rule) in controller.known_attacks:
                self.report(flow, kind, reason, probability, rate=rate)
            return
        event = self.report(flow, kind, reason, probability, rate=rate)
        is_new = not event.states
        controller._block_flow(self.datapath, flow.port, event, flow, BLOCK_SECONDS, only_syn)
        if not controller.monitor_only and place.kind != "router":
            controller.caught[(self.dpid, flow.port, flow.key[0])] = time.monotonic() + BLOCK_SECONDS
        if is_new and not is_part:
            controller._note_flood(self, flow, is_certain)

    # Stops several flows that are only a flood together. The slowest can be normal traffic of the same host.
    def stop(self, members, reason, probability=None, is_certain=True, is_crowd=False):
        rate = sum(flow.rate for flow in members)
        strongest = sorted((flow for flow in members if flow.rate >= MIN_SHARE_OF_FLOOD * rate or not is_certain), key=lambda flow: flow.rate, reverse=True)
        if is_certain and (not strongest or len(strongest) > MAX_BLOCKS_PER_FLOOD):
            flow = max(members, key=lambda flow: flow.rate)
            self.slow_down(flow, reason, self.controller._slow_names(self.dpid, flow)[-1 if is_crowd else 0], rate)
            for flow in members:
                flow.result = "DROP"
            return
        kind = "distributed" if is_crowd or len(strongest) > 1 else "flood"
        for n, flow in enumerate(strongest[:MAX_UNCERTAIN_BLOCKS]):
            self.block(flow, kind, reason, probability, is_certain, is_part=n > 0)

    # Limits everything from a port to a low rate. If others may use the port as well, only a part of it.
    # name: one of _slow_names, or the first of them
    def slow_down(self, flow, reason, name=None, rate=None):
        controller, port = self.controller, flow.port
        name = name or controller._slow_names(self.dpid, flow)[0]
        is_pair = name[2:3] == ("pair",)
        by_target = not is_pair and name[-1] == controller._target(flow)
        event = controller._event("port", (self.dpid, *name), src_mac=None if by_target else flow.key[0],
                                  dst_ip=flow.key[3] if by_target else None, rate=min(round(rate or flow.rate), MAX_REPORTED_RATE),
                                  reason=f"Switch {self.dpid}, port {port}: {reason}"[:200])
        if event.states.get(self.dpid) not in (None, "failed", "missing", "expired"):
            return
        match, free = {"in_port": port}, ()
        if by_target:
            match |= {"eth_type": IPV4, "eth_dst": flow.key[1]}
            if not flow.is_wide and controller._target(flow) != flow.key[1]:
                match["ipv4_dst"] = flow.key[3]
            free = self.known_users(flow, name)
        elif is_pair:
            match |= {"eth_src": flow.key[0], "eth_dst": flow.key[1]}
            free = self.known_users(flow, name)
        elif "card" in name:
            match["eth_src"] = flow.key[0]
        self.limit(event, match, SLOW_PRIORITY, name, free)

    def limit(self, event, match, priority, name, free=()):
        controller = self.controller
        if not controller.monitor_only:
            for user in free:
                src_mac, dst_mac, src_ip, dst_ip, protocol = user.key
                self.datapath.send_msg(switch_rules.exception(self.datapath, {
                    "in_port": user.port, "eth_type": IPV4, "eth_src": src_mac, "eth_dst": dst_mac, "ipv4_src": src_ip, "ipv4_dst": dst_ip, "ip_proto": protocol}))
        controller._block(self.datapath, event, match, priority, name=name, meter=switch_rules.TARGET_METERS, free=frozenset(user.key for user in free))
        say(f"[🛡️ DEFENSE] {event.reason}: {'only reported' if controller.monitor_only else f'LIMITED to {SLOW_PACKETS_PER_SECOND} packets/s'}!")
        controller._report(event)

    # Users who were there before the flood, and who are not a part of it. If one of them starts a flood, it is judged as usual.
    def known_users(self, flow, name):
        def is_known(user):
            since = self.controller.arrivals.get((self.dpid, *user.key), (0,))[0]
            names = *self.controller._slow_names(self.dpid, user), self.controller._pair_name(user)
            return user.port == flow.port and user.result == "ALLOW" and not user.is_wide and name in names \
                and time.monotonic() - since > SOURCE_WINDOW_SECONDS
        return sorted(filter(is_known, self.seen.flows), key=lambda user: user.rate, reverse=True)[:MAX_KNOWN_USERS]

    # flow: the one that sends most of the connection attempts of its port. If it is None, nobody knows whose they are, and
    # none of the flows may be blamed: only the connection attempts of the port get a limit.
    def block_syn(self, flow, flows, rate):
        controller, port = self.controller, flows[0].port
        reason = f"{round(rate)} TCP connection attempts/s from switch {self.dpid}, port {port}"
        if flow:
            before = flow.result
            self.block(flow, "flood", reason, only_syn=True, rate=rate)
            if rate < flow.rate / 2:
                flow.result = before  # Most of it is something else, for example a download
            return
        targets = Counter()
        for flow in flows:
            targets[flow.key[1]] += flow.rate
        target, share = targets.most_common(1)[0]
        name = ("syn", port)
        event = controller._event("port", (self.dpid, *name), rate=min(round(rate), MAX_REPORTED_RATE), reason=reason)
        if event.states.get(self.dpid) in (None, "failed", "missing", "expired"):
            match = {"in_port": port, "eth_type": IPV4, "ip_proto": 6, "tcp_flags": switch_rules.SYN}
            if share >= sum(targets.values()) / 2:
                match["eth_dst"] = target
            self.limit(event, match, SYN_PRIORITY, name)
            if controller.policy.port(self.dpid, port).kind == "host":
                controller._note_flood(self, flows[0])  # Nobody else uses this port
