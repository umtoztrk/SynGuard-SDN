"""Decides about what enters the network at a port that the network policy describes.

A sender can write any address into its packets, but it cannot choose its port. So whatever is too much is stopped where it
enters. The only difficult question is who has started it: the attacked host answers, and its answers can be just as many.
The numbers of both directions often look the same. Then these rules decide, see _role:

source   It was the first, and nobody sends it anything, or it opens connections. This is certain.
starter  It was the first, but it also gets something. Likely, but an attacker can wait to be called.
unclear  The other one was the first, so these can be answers. A service can send many packets for each question. Or it
         refuses what it gets.
victim   Somebody else uses its address, or the address of the host that it answers.

A victim is never blocked. If it is not certain, only the packets between these two hosts are blocked or limited, never more.
Afterwards the truth is visible: whoever only answers falls silent when the other one is stopped, and its block is removed."""
from collections import Counter, defaultdict
from dataclasses import replace
from math import isclose
import time

from control_channel import MAX_NORMAL_PKTS_PER_S, SMALL_FLOOD_PKTS_PER_S
from telemetry.counter_consistency import EXCESS, MARGIN, suspect_ports
from limits import (
    ANSWERED_SHARE, BLOCK_SECONDS, FULL_PACKET_BYTES, MAX_BLOCKS_PER_FLOOD, MAX_ECHO_CAUSES,
    MAX_FLOODS_PER_PORT, MAX_KNOWN_USERS, MAX_REPORTED_RATE, MAX_UNANSWERED, MAX_UNCERTAIN_BLOCKS, MIN_BYTES_PER_CONFIRMATION,
    MIN_SHARE_OF_FLOOD, MIN_SYN_FLOOD, MIN_UNCLEAR_FLAGS, OFTEN_SECONDS, REFUSED_SHARE, REFUSING_SECONDS, SLOW_PACKETS_PER_SECOND,
    SOURCE_WINDOW_SECONDS, SYN_SHARE, USUAL_SECONDS, is_group_address, say)
import switch_rules
from switch_rules import IPV4, SLOW_PRIORITY, SYN_PRIORITY


class DescribedPorts:
    """The part of the controller that judges described ports. It uses the attributes of DDoSDetectionController."""
    # flows: those that enter here. groups: of small packets, with the decision of the model like the flows
    def _judge_described(self, datapath, seen, direct_ratings, groups):
        floods = Floods(self, datapath, seen)
        possible_replies = {}
        direct_drops = set()
        deferred = set()

        def block_or_defer(flow, role, reason, probability, *, direct):
            # Both direct alarms and suspected causes can be read in either order.
            if role == "unclear" and self._matches_icmp_opener(seen, flow):
                possible_replies[flow.id] = (flow, reason, probability, direct)
            else:
                floods.block(flow, "flood", reason, probability, is_certain=role == "source")
                if direct and flow.key[4] == 1:
                    direct_drops.add(flow.id)

        flows = []
        for flow, decision in direct_ratings:
            flows.append((flow, decision))
            reason = self._why_too_much(seen, flow, decision)
            if reason:
                is_refused = reason.startswith("The target refuses")  # Then it is no answer to anybody
                role = "source" if is_refused else self._role(seen, flow)
                if reason == "Model" and role == "source" and floods.defer_skewed(flow, decision["probability"]):
                    deferred.add(flow.id)
                    continue
                is_misused = False
                if role == "source":
                    self.attackers[flow.key] = (flow.rate, self.clock)
                else:
                    is_misused = self._look_for_cause(seen, flow)
                if role == "victim" or (role == "unclear" or is_misused and flow.is_small) and self._gets_time(seen.dpid, flow):
                    flow.result = "ECHO"
                    floods.report(flow, "echo" if role == "victim" else "reply", reason, decision["probability"], {seen.dpid: "none"})
                else:
                    block_or_defer(flow, role, reason, decision["probability"], direct=True)
        for flow, decision in flows:
            if flow.id in deferred:
                continue
            answers, is_stranger = self._suspicion(flow)
            if answers and flow.result == "ALLOW" and not flow.is_wide and flow.id not in possible_replies:
                role = "source" if is_stranger else self._role(seen, flow)
                if role in ("source", "starter") or role == "unclear" and not self._gets_time(seen.dpid, flow):
                    reason = f"Causes {round(answers)} answers/s" + (" with the address of somebody else" if is_stranger else "")
                    block_or_defer(flow, role, reason, decision["probability"], direct=False)

        # A suspicion inferred from the reverse traffic cannot cancel the very
        # alarm that raised it. Only two residual suspicions may use a previous
        # direct match, for one further sample on the same connection and ports.
        connection, previous, when = self.icmp_replies.pop(seen.dpid, (None, (), 0))
        recent = connection is datapath and 0 < self.clock - when < self.window
        matched = set()
        for flow, reason, probability, direct in possible_replies.values():
            request = seen.answer(flow)
            pair = (request.id, flow.id)
            if request.id in direct_drops or (not direct and recent and pair in previous and request.result == "DROP"):
                if direct and request.id in direct_drops:
                    matched.add(pair)
                flow.result = "ECHO"
                floods.report(flow, "reply", reason, probability, {seen.dpid: "none"})
            else:
                floods.block(flow, "flood", reason, probability, is_certain=False)
        if matched:
            self.icmp_replies[seen.dpid] = (datapath, matched, self.clock)

        flows = [flow for flow, _ in flows]
        for sender, members, rate in self._syn_floods(seen, flows):
            floods.block_syn(sender, members, rate)
        # The SYN counters above are independent. Do not re-use a suspect flow
        # rate as evidence for a group, a sum or a distributed flood.
        if deferred:
            flows = [flow for flow in flows if flow.id not in deferred]
        for group, decision in groups:
            rest = [flow for flow in group.members if flow.result == "ALLOW" and flow.id not in deferred]
            if decision["action"] == "drop" and rest:
                if len(rest) < len(group.members):  # Without those that are stopped already
                    group = self._combine(seen.dpid, rest)
                    if group is None:
                        continue
                    decision = self._ask_ai([group])[0]
                    if decision["action"] != "drop":
                        continue
                roles = {self._role(seen, flow) for flow in rest}
                if "unclear" not in roles or not self._is_new(("group", group.id)):
                    floods.stop(rest, f"Part of {round(group.rate)} small packets/s from one sender, spread over {len(rest)} flows",
                                decision["probability"], is_certain=roles == {"source"})
        for members, reason, name in self._other_sums(seen, flows):
            # Whoever may only answer gets time, until the flood behind that is found
            members = [flow for flow in members if flow.result == "ALLOW" and not (self._role(seen, flow) == "unclear" and self._gets_time(seen.dpid, flow))]
            for flow in members:
                if self._role(seen, flow) != "source":  # A service that somebody asks with a forged address, for example
                    self._look_for_cause(seen, flow)
            if members:
                floods.stop(members, reason, is_certain=all(self._role(seen, flow) == "source" for flow in members), name=name)
        self._stop_crowds(seen, floods, flows)

    # ---- is it too much? ----
    # The model knows only one kind of flood. These rules mostly protect fast, but normal traffic. Returns the reason.
    def _why_too_much(self, seen, flow, decision):
        place, answer = self.policy.port(seen.dpid, flow.port), self._answer(seen, flow)
        if flow.is_history or self._service(flow):  # A service has a limit for the sum of a sender, see _other_sums
            return None
        if flow.is_wide and (not flow.is_small or place.kind == "router" or self._confirms(seen, flow) or self._role(seen, flow) != "source"):
            return None  # Can be many users together. Their sum is judged with the crowds and in _other_sums.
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
        src_mac, src_ip = flow.key[0], flow.key[2]
        home = self.homes.get(src_mac)
        if home and self.policy.port(*home).kind == "router":
            return service  # Nobody can check the addresses behind it, and nobody else may take its rights away
        # After a restart of the controller, nothing is known about a conversation that goes on
        is_unknown = not home or not self.known_addresses.get(home[0], {}).get(src_mac)
        return service if is_unknown or self._owner(src_ip) == src_mac else None

    # What the target sends back. A gateway with a virtual address answers with the address of its own network card, so
    # it only has to come from the same port, or also from a router.
    def _answer(self, seen, flow):
        if flow.id not in seen.answers:
            parts = [part for part in seen.towards(flow) if part.key[0] == flow.key[1] or self._is_same_port(part.key[0], flow.key[1])]
            rate = sum(part.rate for part in parts)
            seen.answers[flow.id] = replace(parts[0], rate=rate, size=sum(part.rate * part.size for part in parts) / rate) if parts else None
        return seen.answers[flow.id]

    # Whose packets are those of a network card? At a shared port, each card is somebody else. All routers together are one, and
    # so are all ports of one device.
    def _place(self, mac):
        home = self.homes.get(mac)
        port = self.policy.port(*home) if home else None
        return mac if home is None or port.kind == "shared" else "routers" if port.kind == "router" else port.device or home

    def _is_same_place(self, mac, other):
        return self._place(mac) == self._place(other)

    # Two network cards at a shared port can be one server with two cards. So one may answer what the other one gets, but each
    # is judged alone.
    def _is_same_port(self, mac, other):
        return self._is_same_place(mac, other) or self.homes.get(mac, ()) == self.homes.get(other)

    # The network card that an IP address belongs to: the first one that has used it as its own first address. A sender can
    # write any address into its packets, and even make others send their answers to it. None if nobody knows, for example
    # behind a router.
    def _owner(self, address):
        if self.owners[0] != self.clock:  # Once per evaluation
            owners = {}
            for mac, (dpid, _) in list(self.homes.items()):
                for first, times in list(self.known_addresses.get(dpid, {}).get(mac, {}).items())[:1]:
                    owners[first] = min(owners.get(first, (times[0], mac)), (times[0], mac))
            self.owners = (self.clock, {first: mac for first, (_, mac) in owners.items()})
        return self.owners[1].get(address)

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
        if self._flags(receiver) is None:  # Its switch is away, has not been measured yet, or does not count at this port
            receiver = (seen.dpid, answer.port)
            name = (*receiver, *answer.key[2:4])
            if not self._can(seen.dpid, "TCP flags") or answer.is_wide:
                return False
            if name not in self.exact_flags:
                self._count_exactly(name, flow.rate)
                return self.clock - self.exact_since.get(name, (0,))[0] < self.window
            _, refusals, when, total = self.exact_flags[name]
            refuses = min(1, refusals / max(total, 1))
        else:
            refuses, when = self._shares(receiver[0], replace(answer, port=receiver[1]), importance=flow.rate)[1], self.flags[receiver][-1]
        # Who opens many connections itself also refuses the answers to them. That says nothing about this transfer.
        refused = answer.rate * refuses - self._opened(receiver)
        if refused < flow.rate * REFUSED_SHARE:
            return True
        # Many of its packets are refused, so it is a flood that hides behind a transfer. Or somebody else uses the
        # address of the sender, to have it blocked. The switch that sees this may be measured a moment later.
        return self._strangers(flow.key, True) >= refused / 2 or self._is_first_time(seen.dpid, flow, when)

    # The first refusals can belong to something that has just ended. But not again and again: somebody can flood in pulses.
    def _is_first_time(self, dpid, flow, when):
        if not self._is_new(("refused", flow.id), when):
            return False
        return not self._is_often(("refused", dpid, self._sender(dpid, flow), self._target(flow)), when, OFTEN_SECONDS)

    # How many packets of a flow the target refuses, if that are too many to be normal: a flood that hides among the
    # confirmations of a download does not belong to any connection. Not if somebody else uses the same address.
    def _refused(self, seen, flow, answer):
        if flow.key[4] != 6 or answer is None:
            return 0
        receiver = self._receiver(seen, flow, answer)
        refused = answer.rate * self._shares(receiver[0], replace(answer, port=receiver[1]))[1] - self._opened((seen.dpid, flow.port))
        # Not either if somebody uses the address of the one who refuses: then the target has only answered to that
        if refused < max(MIN_SYN_FLOOD, flow.rate / 10) or max(self._strangers(flow.key, True), self._strangers(flow.opposite, True)) >= refused / 2 \
                or self._is_first_time(seen.dpid, flow, self.flags[receiver][-1]):
            return 0
        return refused

    # Returns False for a stream of large packets that nobody confirms. Refusals are no confirmations.
    def _is_answered(self, seen, flow):
        if flow.is_wide:  # Without IP addresses, everything between the two network cards counts
            flags = self._flags(self.homes.get(flow.key[1]))
            return seen.between[flow.key[1], flow.key[0]] >= flow.rate * ANSWERED_SHARE and not (flags and flags[1] >= flow.rate * REFUSED_SHARE)
        answer = self._answer(seen, flow)
        if answer is None:
            return False
        receiver = self._receiver(seen, flow, answer)
        self._shares(receiver[0], replace(answer, port=receiver[1]))  # Asks for own counters if there are refusals
        _, refusals, when, total = self.exact_flags.get((*receiver, *answer.key[2:4]), (0, 0, -self.window, 0))
        # Both numbers from the same moment. Another switch is measured at another one, and a flood that has just ended
        # would make the present confirmations look like refusals.
        confirmations = total - refusals if self.clock - when < self.window else answer.rate
        # The flow can also contain small packets that nobody has to confirm, for example answers to connection attempts
        return confirmations >= min(flow.rate, flow.rate * flow.size / FULL_PACKET_BYTES) * ANSWERED_SHARE

    # ---- who has started it? ----
    def _matches_icmp_opener(self, seen, flow):
        # The counters have no ICMP type. Infer a possible echo only for a known
        # opener and an exact reverse pair on separate, directly attached hosts.
        if flow.key[4] != 1 or self._opener(flow) != flow.key[1]:
            return False
        request = seen.answer(flow)
        if not request or request.port == flow.port or request.size != flow.size:
            return False
        # Allow a small sampling skew across the two counters. Recheck every time.
        return isclose(request.rate, flow.rate, rel_tol=0.01) and all(
            self.policy.port(seen.dpid, part.port).kind == "host"
            and self.homes.get(part.key[0]) == (seen.dpid, part.port)
            for part in (request, flow))

    def _role(self, seen, flow):
        if flow.id not in seen.roles:
            seen.roles[flow.id] = self._find_role(seen, flow)
        return seen.roles[flow.id]

    def _find_role(self, seen, flow):
        caused, opener = seen.caused(flow), self._opener(flow)
        # Another card at its port is most likely the same sender
        is_first = opener is not None and self._is_same_port(opener, flow.key[0])
        if caused >= flow.rate * ANSWERED_SHARE:
            self.was_caused[flow.key] = (self.clock,)
        # Nobody answers by opening connections. If nobody else uses this port, the counter of the port is enough.
        is_alone = self.policy.port(seen.dpid, flow.port).kind == "host"
        opens, refuses = self._shares(seen.dpid, flow, at_most=is_alone)
        is_opening = opens >= 0.5
        answer = self._answer(seen, flow)
        forged = caused - (answer.rate if answer else 0)  # Questions of somebody who uses the address of the receiver
        is_answer = self._can_be_an_answer(flow)
        # A service can send several large packets for each question, but not many small ones
        enough = flow.rate * (0.5 if flow.is_small else ANSWERED_SHARE)
        # A third, because the real owner of the address refuses each answer to a forged question, so that these are half at most
        # Or it refuses the real answers to somebody who uses its address, at most one for each of them
        is_refusing = flow.is_small and caused >= enough and self._strangers(flow.key) >= flow.rate / 2
        if not (is_opening and is_alone) and is_answer and (forged >= max(caused / 3, enough) or is_refusing):
            return "victim"
        # The last answers to a flood are measured when the flood has been stopped already, so they seem to have no cause
        if is_opening or (is_first or opener is None) and not is_answer:
            return "source"
        rate, when = self.attackers.get(flow.opposite, (0, 0))
        if self.clock - when < self.window and flow.rate <= 1.5 * rate:
            return "victim"  # The other one is certainly the source, and its block does not work yet
        return "starter" if refuses < 0.5 and is_first else "unclear"

    # A victim can be measured before the flood that it answers, on another switch. It gets a little time, but not often:
    # an attacker can try to look like a victim. Whoever gets nothing at all from its target does not answer it.
    def _can_be_an_answer(self, flow):
        return self.clock - self.was_caused.get(flow.key, (-self.window,))[0] < self.window

    def _gets_time(self, dpid, flow):
        if not self._can_be_an_answer(flow):
            return False
        name = (dpid, self._sender(dpid, flow), self._target(flow))  # Not the addresses, because an attacker can change them
        starts, last = self.patience.get(name, ([], 0))
        if self.clock - last > self.window:
            starts = [start for start in starts if self.clock - start < BLOCK_SECONDS] + [self.clock]
        self.patience[name] = (starts, self.clock)
        return self.clock - starts[-1] < REFUSING_SECONDS and len(starts) <= MAX_ECHO_CAUSES

    # Packets per second that others send with the IP address of this conversation to the same target. at_other_ports: also
    # those behind another router. They can belong to the same user, but nobody knows.
    def _strangers(self, key, at_other_ports=False):
        rate, elsewhere, when = self.shared.get(key, (0, 0, 0))
        return (max(rate, elsewhere) if at_other_ports else rate) if self.clock - when < self.window else 0

    def _note_shared_addresses(self, seen):
        for pair, flows in seen.receivers.items():
            if pair[0] is None or len({flow.key[0] for flow in flows}) == 1:
                continue
            total, places = Counter(), Counter()  # There can be thousands of cards, so they are not compared one by one
            for flow in flows:
                total[flow.key[1]] += flow.rate
                for place in {self._place(flow.key[0]), self.homes.get(flow.key[0])}:
                    places[flow.key[1], place] += flow.rate
            owner = self._owner(pair[0])
            for flow in flows:
                src_mac, dst_mac = flow.key[:2]
                if self.homes.get(dst_mac, (seen.dpid,))[0] == seen.dpid:  # Only the switch of the target sees all of them
                    # Whoever uses the address of somebody else cannot complain that others use it too. But an attacker can have
                    # been the first one with this address. So whoever gets answers is not blamed for refusals, see _refused.
                    is_owner = owner is None or self._is_same_place(owner, src_mac) or self._place(src_mac) == "routers"
                    self.shared[flow.key] = (total[dst_mac] - places[dst_mac, self._place(src_mac)] if is_owner else 0,
                                             total[dst_mac] - places[dst_mac, self.homes.get(src_mac)] if is_owner or seen.is_served(flow) else 0, self.clock)

    # The model does not know floods with content. But the target answers them with small packets, and those are found. So
    # the flows that cause them are suspected. They may have entered at another switch, which then decides with all it sees.
    # Returns True if somebody uses a foreign address for that.
    def _look_for_cause(self, seen, answer):
        # It may only refuse the answers to somebody who uses its address. This is only certain if its address is known to belong
        # to it. What it seems to answer can be forged as well, so that is looked at in any case.
        owner = self._owner(answer.key[2])
        is_used = owner and self._is_same_port(owner, answer.key[0]) and self._role(seen, answer) == "victim" and self._strangers(answer.key) >= MIN_UNCLEAR_FLAGS
        for flow in seen.receivers.get(answer.key[2:], ()) if is_used else ():
            if flow.key[1] == answer.key[1] and not self._is_same_port(flow.key[0], answer.key[0]) and not seen.is_served(flow):
                self.suspects[flow.key] = (answer.rate, flow.rate, True, self.clock)
        causes = seen.towards(answer)
        # Neither the owner of the address nor the one who gets the answers. An attacker can be one of them, but not a stranger
        # then: it could have been the first one with this address, or have told others that it is at its network card.
        known = [mac for mac in (self._owner(answer.key[3]), answer.key[1]) if mac]
        strangers = [flow for flow in causes if not seen.is_served(flow) and not any(self._is_same_port(flow.key[0], mac) for mac in known)]
        # Nobody has a reason to use the address of somebody else, so already a few packets of a stranger are too many: half of
        # what is enough to look like a victim, see _find_role. If the owner sends too much as well, that is visible as soon as
        # the strangers are stopped.
        few = min(MIN_UNCLEAR_FLAGS, answer.rate * ANSWERED_SHARE / 2)
        if sum(flow.rate for flow in strangers) >= few:
            causes, self.was_forged[answer.key] = strangers, (self.clock,)
        elif is_used or self.clock - self.was_forged.get(answer.key, (-self.window,))[0] < self.window:
            return True  # Or they have just been stopped, and the last answers to them are still counted
        else:
            opens = answer.rate * self._shares(seen.dpid, answer, at_most=True)[0]
            if opens > MIN_SYN_FLOOD or (answer.rate - opens) * MIN_BYTES_PER_CONFIRMATION <= sum(flow.rate * flow.size for flow in causes):
                return False  # Whoever opens so many connections does not only answer. Or these are the confirmations of a transfer.
            if answer.is_small and sum(flow.rate for flow in causes) < answer.rate / 2:
                return False  # Too few, see _find_role
        explained = 0
        for flow in sorted(causes, key=lambda flow: flow.rate, reverse=True):
            # If the strongest ones explain the answers already, nobody else is suspected
            if flow.rate >= (few / 10 if causes is strangers else answer.rate / 10) and (causes is strangers or explained < answer.rate / 2):
                self.suspects[flow.key] = (answer.rate, flow.rate, causes is strangers, self.clock)
                explained += flow.rate
        return causes is strangers

    # Returns how many answers a flow seems to cause, and whether it uses the address of somebody else for that
    def _suspicion(self, flow):
        answers, rate, is_stranger, when = self.suspects.get(flow.key, (0, 0, False, 0))
        # It must still be going on. The end of an answer to a flood that has just been stopped looks different.
        return (answers, is_stranger) if self.clock - when < self.window and flow.rate >= rate / 2 else (0, False)

    # ---- sums ----
    # Whoever is behind a port, as exactly as the port allows: the sender can choose its addresses.
    def _sender(self, dpid, flow):
        kind = self.policy.port(dpid, flow.port).kind
        return {"host": (flow.port,), "router": (flow.port, flow.key[0], flow.key[2])}.get(kind, (flow.port, flow.key[0]))

    # The attacked host. Behind a router there are many, which only have different IP addresses. A packet to a group address
    # reaches everybody, whichever group it is.
    def _target(self, flow):
        if is_group_address(flow.key[1]):
            return "everybody"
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
    # sends to many targets behind a router. Yields the flows, the reason, and what to limit if it is not the usual.
    def _other_sums(self, seen, flows):
        services, streams, routers = defaultdict(list), defaultdict(list), defaultdict(list)
        for flow in flows:
            place, service, role = self.policy.port(seen.dpid, flow.port), self._service(flow), self._role(seen, flow)
            if flow.result != "ALLOW" or flow.is_history or role == "victim":
                # Somebody asks a service with the address of another host. With TCP that is not possible, so there it is a
                # receiver that confirms with another network card.
                if role == "victim" and flow.key[4] != 6 and flow.rate > MAX_UNANSWERED["TCP"] and self._is_stream(seen, flow):
                    self._look_for_cause(seen, flow)
                continue
            sender, protocol = self._sender(seen.dpid, flow), flow.key[4]
            if service and (flow.key[3] == str(service.address) or role == "source"):
                services[(sender, service)].append(flow)
            is_stream = self._is_stream(seen, flow)
            if is_stream:
                for group in ("TCP", "all") if protocol == 6 else ("all",):  # Many protocols together are one flood as well
                    streams[(sender, self._target(flow), group)].append(flow)
            is_loose = flow.is_small and not self._confirms(seen, flow)
            if place.kind != "router" and not service and not flow.is_wide and (is_loose or is_stream or protocol != 6):
                streams[(sender, self._target(flow), "any")].append(flow)  # The fixed limit does not grow with the number of addresses
            # Not what somebody behind the router has asked for, for example a video
            if place.kind in ("host", "shared") and self._target(flow) == flow.key[3] and not service and role == "source" and (is_stream or is_loose):
                routers[(sender, flow.key[1])].append(flow)
        for (_, service), members in services.items():
            rate = sum(flow.rate for flow in members)
            if rate > service.max_packets_per_second:
                yield members, f"{round(rate)} packets/s, above the limit of the service {service.name}", None
        for (sender, target, group), members in streams.items():
            rate = sum(flow.rate for flow in members if flow.result == "ALLOW")
            # The answers of the first second may not have arrived yet. But somebody behind a router can change its address.
            name = ("answer", seen.dpid, sender[0], target, group)
            if rate > MAX_UNANSWERED[group] and (not self._is_new((*name, sender)) or self._is_often(name, sender)):
                yield members, f"{round(rate)} packets/s from one sender" if group == "any" else f"Nobody answers these {round(rate)} packets/s", None
        for (sender, target), members in routers.items():
            rate = sum(flow.rate for flow in members if flow.result == "ALLOW")
            if rate > MAX_NORMAL_PKTS_PER_S and not self._is_new(("router", seen.dpid, sender, target)):
                yield members, f"{round(rate)} packets/s that nobody answers, to {len(members)} addresses behind a router", self._pair_name(members[0])

    # Returns True if several others have been new for the same reason within this time
    def _is_often(self, name, sender, seconds=BLOCK_SECONDS):
        others = {other: when for other, when in self.often.get(name, ({}, 0))[0].items() if self.clock - when < seconds}
        others[sender] = self.clock
        self.often[name] = (others, self.clock)
        return len(others) > MAX_FLOODS_PER_PORT

    # Large packets that nobody confirms, and that the policy does not allow
    def _is_stream(self, seen, flow):
        service = self._service(flow)
        return not flow.is_small and (flow.is_wide or bool(flow.key[4])) and not (service and flow.key[4] != 6) and not self._is_answered(seen, flow)

    # Many hosts can flood one target together while each of them stays below every limit. All small packets in the whole
    # network are added up, each at the port where it enters, and so are all large packets that nobody answers, whatever the
    # role of their sender is. The strongest ports are stopped first, and not network cards: a sender can invent cards, but
    # not ports. Among them, the one whose rate has grown the most comes first. So normal clients of the target keep their
    # connection, also if they are as fast as each of the attackers.
    def _stop_crowds(self, seen, floods, flows):
        here = defaultdict(lambda: defaultdict(list))
        for flow in flows:
            is_loose = flow.is_small and not self._confirms(seen, flow) and not self._service(flow)
            role, target = self._role(seen, flow), (self._target(flow), "small" if flow.is_small else "unanswered")
            # Small packets of a victim are answers to at least half as many questions. With large ones, an accomplice with the
            # address of the target can make somebody look like a victim, so those count.
            if flow.result != "ALLOW" or flow.is_history or not (is_loose or self._is_stream(seen, flow)) or role == "victim" and flow.is_small:
                continue
            # Whoever may only answer counts from the second measurement on. Noted for the port, because the addresses can be
            # new every second.
            is_certain = role == "source" or role == "starter" and flow.is_small
            if is_certain or not self._is_new(("crowd", seen.dpid, flow.port, target)):
                here[target][self._sender(seen.dpid, flow)].append(flow)
        loads = {}
        for target, senders in here.items():
            for sender, members in senders.items():
                rate = sum(flow.rate for flow in members)
                usual = self.usual.get((seen.dpid, target, sender), (0,))[0]
                loads.setdefault(target, {})[sender] = (rate, max(0, rate - usual))
        self.loads[seen.dpid] = (self.clock, loads)
        current = [(switch, targets) for switch, (when, targets) in list(self.loads.items()) if self.clock - when <= self.window]
        for target, senders in here.items():
            rates = {(switch, sender): load for switch, targets in current for sender, load in targets.get(target, {}).items()}
            total = rest = sum(rate for rate, _ in rates.values())
            if total <= MAX_NORMAL_PKTS_PER_S:
                for sender in senders:  # What is usual follows slowly, or a flood just below the limit would soon be usual as well
                    usual = self.usual.get((seen.dpid, target, sender), (0,))[0]
                    self.usual[(seen.dpid, target, sender)] = (usual + (loads[target][sender][0] - usual) / USUAL_SECONDS, self.clock)
                continue
            ports, grown = Counter(), Counter()
            for (switch, sender), (rate, more) in rates.items():
                ports[switch, sender[0]] += rate
                grown[switch, sender[0]] += more
            strongest = max(ports.values())

            def order(who):
                port = (who[0], who[1][0])
                return ports[port] >= strongest / 2, grown[port], rates[who]
            stopped = defaultdict(list)
            for switch, sender in sorted(rates, key=order, reverse=True):
                if rest <= MAX_NORMAL_PKTS_PER_S:
                    break
                rest -= rates[(switch, sender)][0]
                if switch == seen.dpid:  # The others are stopped when their switch is measured
                    stopped[sender[0]] += senders[sender]
            for members in stopped.values():
                floods.stop(members, f"Part of {round(total)} {target[1]} packets/s from several sources to {members[0].key[3] or members[0].key[1]}",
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
            free = [flow for flow in tcp if flow.result != "DROP"]

            def unexplained(flow):  # Packets that do not confirm anything
                answer = self._answer(seen, flow)
                rest = flow.rate - (answer.rate * answer.size / MIN_BYTES_PER_CONFIRMATION if answer else 0)
                return rest if flow.is_small else rest / 100
            large = [flow for flow in free if not flow.is_wide and flow.rate >= flags[0] / 2]
            if place.kind != "host":  # Somebody else can have sent them, and a download has many confirmations as well
                suspects, large = large, [flow for flow in large if self._shares(seen.dpid, flow)[0] * flow.rate >= flags[0] / 2]
                if suspects and not large and self._is_new(("syn", seen.dpid, port)):
                    continue  # The next measurement knows it exactly, see _shares
            if free:
                yield max(large, key=unexplained, default=None), free, flags[0]

    # ---- limits for a whole port ----
    # The rules that can limit this flow: everything from the port of a host or from a network card, or the way to one target
    def _slow_names(self, dpid, flow):
        if self._target(flow) == "everybody":  # Other packets of a server for television go on
            return [("slow", flow.port, "everybody")]
        kind, to_target = self.policy.port(dpid, flow.port).kind, ("slow", flow.port, self._target(flow))
        return {"host": [("slow", flow.port)], "shared": [("slow", flow.port, "card", flow.key[0]), to_target]}.get(kind, [to_target])

    # The same, only between two network cards
    @staticmethod
    def _pair_name(flow):
        return ("slow", flow.port, "pair", *flow.key[:2])

    # Flows that are limited already. They still look like a flood, because the switch also counts the packets that the
    # limit drops. Known users are not limited.
    def _is_slowed(self, limits, dpid, flow):
        # An exception from one limit is one from all, because the switch looks for it first
        return any(name in limits for name in (*self._slow_names(dpid, flow), self._pair_name(flow))) and not any(flow.key in block.free for block in limits.values())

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
            # A limit is not renewed, because nobody can see whether normal traffic is all that is left. If the flood goes on,
            # it is limited again at once.
            if count >= MAX_FLOODS_PER_PORT:
                floods.slow_down(flow, f"{len(notes)} floods within {BLOCK_SECONDS} seconds, with different addresses", name)
            elif (floods.dpid, name) in self.ended_limits:
                floods.slow_down(flow, "The flood goes on after its limit has ended", name)


class Floods:
    """What is done about the floods of one measurement."""
    def __init__(self, controller, datapath, seen):
        self.controller, self.datapath, self.seen, self.dpid = controller, datapath, seen, datapath.id
        self.suspect = None

    def defer_skewed(self, flow, probability):
        """Keep the alarm but require fresh evidence for one anomalous model decision.

        This never cancels a previous action. Independent rules and subsequent
        samples still run, even if the discrepancy persists.
        """
        c, port = self.controller, flow.port
        if (not c.check_ingress or c.monitor_only or probability is None or not flow.is_small or flow.key[4] != 6
                or not SMALL_FLOOD_PKTS_PER_S < flow.rate < MAX_NORMAL_PKTS_PER_S
                or c.policy.port(self.dpid, port).kind != "host"):
            return False
        interval = c.intervals.get(self.dpid, 0)
        if interval <= 0 or abs(flow.measured_seconds - interval) > interval * MARGIN:
            return False
        if time.monotonic() - c.clock > interval * MARGIN:
            if self.suspect is None:
                c._decision_snapshot(self.datapath, c.clock, stale=True)
                self.suspect = {}
            return False
        if self.suspect is None:
            self.requests = c.asked.get(self.dpid)
            self.samples = c._decision_snapshot(self.datapath, c.clock)
            self.suspect = suspect_ports(self.samples, self.seen.flows, c.clock, interval)
        ingress = self.suspect.get(port)
        if ingress is None or flow.rate <= ingress * (1 + EXCESS) + 2 / interval:
            return False
        here = self.dpid, port
        if (c.clock - c.deferred_at.get(here, (-BLOCK_SECONDS,))[0] < BLOCK_SECONDS
                or c._was_just_blocked(self.dpid, flow)):
            return False
        # A calculation or a reconnect can outlive the original snapshot.
        if not c.stats_lock.acquire(blocking=False):
            return False
        try:
            if (c.datapaths.get(self.dpid) is not self.datapath or c.asked.get(self.dpid) is not self.requests
                    or c.port_samples.get(self.dpid) is not self.samples or time.monotonic() - c.clock > interval * MARGIN):
                return False
            c.deferred_at[here] = (c.clock,)
        finally:
            c.stats_lock.release()
        # A later confirmed incident must not inherit this diagnostic or its state.
        event = c._event("flood", ("unconfirmed", *flow.rule), {self.dpid: "none"},
                         counter_deferred=True,
                         src_mac=flow.key[0], src_ip=flow.key[2], dst_ip=flow.key[3], rate=round(flow.rate),
                         probability=probability, decision_ms=round((time.monotonic() - c.clock) * 1000, 1),
                         reason=f"Model alarm, counter skew on switch {self.dpid}, port {port}: "
                                f"{round(ingress)} packets/s received, block deferred for this sample")
        c._report(event)
        return True

    def report(self, flow, kind, reason, probability=None, states=(), rate=None):
        event = self.note(flow, kind, reason, probability, states, rate)
        self.controller._report(event)
        return event

    def note(self, flow, kind, reason, probability=None, states=(), rate=None):
        controller, (src_mac, src_ip, dst_ip, _) = self.controller, flow.rule
        event = controller._event(kind, flow.rule, states, src_mac=src_mac, src_ip=src_ip, dst_ip=dst_ip,
                                  rate=min(round(rate or flow.rate), MAX_REPORTED_RATE), reason=reason, probability=probability,
                                  decision_ms=round((time.monotonic() - controller.clock) * 1000, 1))
        return event

    # Blocks the packets of one flow. is_certain: its sender has surely started it, so this counts as a flood of the port.
    def block(self, flow, kind, reason, probability=None, is_certain=True, is_part=False, only_syn=False, rate=None):
        controller, place = self.controller, self.controller.policy.port(self.dpid, flow.port)
        flow.result = "DROP"
        if flow.is_wide:  # It has no address that could be blocked
            self.slow_down(flow, reason, None if is_certain else controller._pair_name(flow))
            return
        # Many users can share the address behind a router. If the flood opens connections, the others keep theirs. If that is
        # not enough, everything is blocked with the next measurement.
        only_syn = only_syn or place.kind == "router" and controller._shares(self.dpid, flow, at_most=True)[0] * flow.rate > MIN_SYN_FLOOD
        if controller._was_just_blocked(self.dpid, flow):
            # The packets from before a block do not make a second incident of another kind, and need no second block
            if (kind, flow.rule) in controller.known_attacks:
                self.report(flow, kind, reason, probability, rate=rate)
            return
        event = self.note(flow, kind, reason, probability, rate=rate)
        is_new = not event.states
        controller._block_flow(self.datapath, flow.port, event, flow, BLOCK_SECONDS, only_syn)
        controller._report(event)  # Now it has a state. Another thread writes it down at once.
        if not controller.monitor_only and place.kind != "router":
            controller.caught[(self.dpid, flow.port, flow.key[0])] = time.monotonic() + BLOCK_SECONDS
        if is_new and not is_part:
            controller._note_flood(self, flow, is_certain)

    # Stops several flows that are only a flood together. The slowest can be normal traffic of the same host.
    # name: what to limit instead, see slow_down
    def stop(self, members, reason, probability=None, is_certain=True, is_crowd=False, name=None):
        rate = sum(flow.rate for flow in members)
        strongest = sorted((flow for flow in members if flow.rate >= MIN_SHARE_OF_FLOOD * rate or not is_certain), key=lambda flow: flow.rate, reverse=True)
        kind = "distributed" if is_crowd or len(strongest) > 1 else "flood"
        for flow in members:
            flow.is_part = True  # So it is no known user, see known_users
        if name or is_certain and (not strongest or len(strongest) > MAX_BLOCKS_PER_FLOOD):
            flow = max(members, key=lambda flow: flow.rate)
            if self.slow_down(flow, reason, name or self.controller._slow_names(self.dpid, flow)[-1 if is_crowd else 0], rate):
                for flow in members:
                    flow.result = "DROP"
                return
            strongest = sorted(members, key=lambda flow: flow.rate, reverse=True)  # They have an exception from this limit
        for n, flow in enumerate(strongest[:MAX_UNCERTAIN_BLOCKS]):
            self.block(flow, kind, reason, probability, is_certain, is_part=n > 0)

    # Limits everything from a port to a low rate. If others may use the port as well, only a part of it.
    # name: one of _slow_names, or the first of them. Returns False if this limit exists already.
    def slow_down(self, flow, reason, name=None, rate=None):
        controller, port = self.controller, flow.port
        name = name or controller._slow_names(self.dpid, flow)[0]
        is_pair = name[2:3] == ("pair",)
        by_target = not is_pair and name[-1] == controller._target(flow)
        event = controller._event("port", (self.dpid, *name), src_mac=None if by_target else flow.key[0],
                                  dst_ip=flow.key[3] if by_target else None, rate=min(round(rate or flow.rate), MAX_REPORTED_RATE),
                                  reason=f"Switch {self.dpid}, port {port}: {reason}"[:200])
        if event.states.get(self.dpid) not in (None, "failed", "missing", "expired"):
            return controller.monitor_only
        match, free = {"in_port": port}, ()
        if by_target:
            match |= {"eth_type": IPV4, "eth_dst": flow.key[1]}
            if name[-1] == "everybody":
                match["eth_dst"] = switch_rules.ALL_GROUPS
            elif not flow.is_wide and controller._target(flow) != flow.key[1]:
                match["ipv4_dst"] = flow.key[3]
            free = self.known_users(flow, name)
        elif is_pair:
            match |= {"eth_src": flow.key[0], "eth_dst": flow.key[1]}
            free = self.known_users(flow, name)
        elif "card" in name:
            match["eth_src"] = flow.key[0]
        self.limit(event, match, SLOW_PRIORITY, name, free)
        return True

    def limit(self, event, match, priority, name, free=()):
        controller = self.controller
        if not controller.monitor_only:
            for user in free:
                self.datapath.send_msg(switch_rules.exception(self.datapath, user.port, user.key))
        controller._block(self.datapath, event, match, priority, name=name, is_limit=True, free=frozenset(user.key for user in free))
        say(f"[🛡️ DEFENSE] {event.reason}: {'only reported' if controller.monitor_only else f'LIMITED to {SLOW_PACKETS_PER_SECOND} packets/s'}!")
        controller._report(event)

    # Users who were there before the flood, and who are not a part of it. If one of them starts a flood, it is judged as usual.
    def known_users(self, flow, name):
        def is_known(user):
            since = self.controller.arrivals.get((self.dpid, *user.key), (0,))[0]
            names = *self.controller._slow_names(self.dpid, user), self.controller._pair_name(user)
            return user.port == flow.port and user.result == "ALLOW" and not user.is_part and not user.is_wide and name in names \
                and time.monotonic() - since > SOURCE_WINDOW_SECONDS
        return sorted(filter(is_known, self.seen.flows), key=lambda user: user.rate, reverse=True)[:MAX_KNOWN_USERS]

    # flow: the one that sends most of the connection attempts of its port. If it is None, nobody knows whose they are, and
    # none of the flows may be blamed: only the connection attempts of the port get a limit.
    def block_syn(self, flow, flows, rate):
        controller, port = self.controller, flows[0].port
        reason = f"{round(rate)} TCP connection attempts/s from switch {self.dpid}, port {port}"
        controller.stopped_attempts[(self.dpid, port)] = (controller.clock,)  # So nobody has to be warned of them
        if flow:
            controller.attackers[flow.key] = (rate, controller.clock)  # Whoever answers this is a victim
            before = flow.result
            self.block(flow, "flood", reason, only_syn=True, rate=rate)
            if rate < flow.rate / 2:
                flow.result = before  # Most of it is something else, for example a download
            return
        targets = Counter()
        for flow in flows:
            targets[flow.key[1]] += flow.rate
        target, share = targets.most_common(1)[0]
        # First only those to the main target, if others use the port as well. If there are too many others, all of them.
        limits = {block.name: block for block in list(controller.rules.values()) if block.dpid == self.dpid and block.name[:2] == ("syn", port)}
        place = controller.policy.port(self.dpid, port)
        is_first = place.kind != "host" and share >= sum(targets.values()) / 2 and not limits
        if limits and rate - sum(block.rate for block in limits.values()) <= place.new_connections:
            return
        name = ("syn", port, target) if is_first else ("syn", port)
        # This rule selects a destination MAC or the whole ingress port. It never selects an IP.
        event = controller._event("port", (self.dpid, *name), rate=min(round(rate), MAX_REPORTED_RATE), reason=reason,
                                  ingress_port=port, target_scope="destination_mac" if is_first else "ingress_port",
                                  dst_mac=target if is_first else None)
        if event.states.get(self.dpid) in (None, "failed", "missing", "expired"):
            match = {"in_port": port, "eth_type": IPV4, "ip_proto": 6, "tcp_flags": switch_rules.SYN}
            if is_first:
                match["eth_dst"] = target
            self.limit(event, match, SYN_PRIORITY, name)
            if place.kind == "host":
                controller._note_flood(self, flows[0])  # Nobody else uses this port
