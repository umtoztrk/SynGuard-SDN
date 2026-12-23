"""Decides about ports that the network policy does not describe.

Nobody knows how many hosts are behind such a port, or whether it leads to another switch. So the controller can only
compare addresses, although a sender chooses them itself, and guess who has started a flood. Every switch on the way
judges the same packets. See "Known limits" in the README."""
from collections import defaultdict
import time

from control_channel import MAX_NORMAL_PKTS_PER_S
from described import Floods
from limits import (
    ANSWERED_SHARE, ARRIVING_SECONDS, BLOCK_SECONDS, ECHO_BLOCK_SECONDS, ECHO_FACTOR, ECHO_SECONDS, MAX_ECHO_CAUSES,
    MAX_REPORTED_RATE, REFUSED_SHARE, SOURCE_WINDOW_SECONDS)


class UnknownPorts:
    """The part of the controller that guesses. It uses the attributes of DDoSDetectionController."""
    # rated: the flows from unknown ports, each with the decision of the model
    def _judge_unknown(self, datapath, seen, rated, received):
        dpid = datapath.id
        flows = [flow for flow, _ in rated]
        for flow, decision in rated:
            answer = seen.answer(flow)
            if flow.is_history or flow.is_wide:  # Many users together. Their sum is judged with the distributed floods.
                decision["action"] = "allow"
            elif flow.key in seen.confirmations:
                if flow.rate <= MAX_NORMAL_PKTS_PER_S or self._flags((dpid, flow.port)) and self._shares(dpid, flow)[0] < REFUSED_SHARE:
                    decision["action"] = "allow"
            elif self._seems_confirmed(dpid, flow, answer):
                decision["action"] = "allow"
        attacks = {flow.id for flow, decision in rated if decision["action"] == "drop"}
        causes = self._causes(flows, attacks)
        for flow, decision in rated:
            if flow.id in causes:
                decision["reason"] = f"Causes {round(causes[flow.id])} small answers/s"
        attacks |= causes.keys()
        attacking = {flow.key for flow in flows if flow.id in attacks}
        rates = {flow.key: flow.rate for flow in reversed(flows)}

        def note(flow, kind, decision, states=()):
            src_mac, src_ip, dst_ip, _ = flow.rule
            return self._event(kind, flow.rule, states, src_mac=src_mac, src_ip=src_ip, dst_ip=dst_ip, rate=min(round(flow.rate), MAX_REPORTED_RATE),
                                reason=decision["reason"], probability=decision["probability"],
                               decision_ms=round((time.monotonic() - received) * 1000, 1))

        def block(flow, kind, decision, seconds=BLOCK_SECONDS):
            flow.result = "DROP"
            if flow.is_wide:
                Floods(self, datapath, seen).slow_down(flow, decision["reason"])
                return
            # The packets from before a block do not make a second incident of another kind
            if self._was_just_blocked(dpid, flow) and (kind, flow.rule) not in self.known_attacks:
                return
            event = note(flow, kind, decision)
            self._block_flow(datapath, flow.port, event, flow, seconds)
            self._report(event)
            if kind in ("flood", "distributed") and not self.monitor_only:
                self.caught[(dpid, flow.port, flow.key[0])] = time.monotonic() + BLOCK_SECONDS

        # Whoever causes the echoes comes first. Otherwise the victims would be noted as the attackers.
        impostors = self._impostors([flow for flow in flows if flow.id in attacks], flows)
        for flow, decision in sorted(rated, key=lambda pair: pair[0].id not in causes and pair[0].id not in impostors):
            if flow.id not in attacks:
                continue
            is_cause = flow.id in causes or flow.id in impostors
            echo_seconds = None if is_cause else self._echo(dpid, flow)
            if echo_seconds == 0:
                flow.result = "ECHO"
                self._report(note(flow, "echo", decision, {dpid: "none"}))
            elif echo_seconds:
                block(flow, "echo", decision, echo_seconds)
            elif self._is_reply(flow, attacking, rates):
                block(flow, "reply", decision)
            else:
                block(flow, "flood", decision)
                self._remember(self.attacks, flow.key, time.monotonic(), impostors.get(flow.id, flow.rate))

        others = [flow for flow in flows if flow.result == "ALLOW" and flow.is_small and flow.key not in seen.confirmations and not flow.is_history]
        for flow, total in self._distributed_floods(others):
            block(flow, "distributed", {"probability": None, "reason":
                  f"Part of {round(total)} small packets/s from several sources to {flow.key[3] or flow.key[1]}"})

    # Returns True for a TCP transfer that the other side seems to confirm. It may be as fast as the line allows.
    def _seems_confirmed(self, dpid, flow, answer):
        if answer is None or flow.key[4] != 6 or flow.is_small or answer.rate < flow.rate * ANSWERED_SHARE or self._flags((dpid, answer.port)) is None:
            return False
        opens, refuses = self._shares(dpid, answer)
        return max(opens, refuses) < REFUSED_SHARE

    # The model does not know floods with content. But the target answers each of their packets with a
    # small one, and it takes these answers for the attack. This finds the flows that cause them.
    def _causes(self, flows, attacks):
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
            owner = [flow for flow in senders if flow.key[0] == dst_mac and self._opener(answer) == dst_mac]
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

    # Many hosts can flood one target together while each of them stays below every limit. All small
    # packets to one address are added up, except confirmations. The strongest senders are stopped until
    # the rest is below the limit, so that slow normal clients of the target keep their connection.
    # flows: those that count. A sender is a network card: splitting a flood over several IP addresses does not make it weaker.
    @staticmethod
    def _distributed_floods(flows):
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

    # Returns True if the flow is an answer to an attack. It is blocked like the attack, but its sender is
    # the victim. Nobody sends more answers than there were questions, so the faster side is the attacker.
    # If both are about equally fast, it is the one that opened the conversation.
    def _is_reply(self, flow, attacks, rates):
        src_mac, dst_mac, src_ip, dst_ip, _ = flow.key
        if flow.opposite in attacks:
            other = rates[flow.opposite]
            if abs(other - flow.rate) > 0.1 * other:
                return other > flow.rate
            return self._opener(flow) == dst_mac
        last, cause, _ = self.attacks.get(frozenset((src_ip, dst_ip)), (0, None, None))
        return cause == flow.opposite and time.monotonic() - last < BLOCK_SECONDS

    # Returns for how long to block traffic that seems to be only a reaction to a flood from somebody else:
    # not at all (0) or shortly. Returns None if it is an attack of its own.
    def _echo(self, dpid, flow):
        if self._shares(dpid, flow)[0] >= 0.5:
            return None  # Nobody answers a flood by opening connections
        src_mac, dst_mac, src_ip, dst_ip, _ = flow.key
        pair, now = frozenset((src_ip, dst_ip)), time.monotonic()
        # Whoever is blocked already must not get away with a shorter block
        with self.attack_lock:
            events = [self.known_attacks.get((kind, flow.rule)) for kind in ("flood", "reply", "distributed")]
        if any(event and now < event.ends and set(event.states.values()) != {"none"} for event in events):
            return None
        # An innocent host uses its own address, not one that it has shown only just now
        known = self.known_addresses.get(dpid, {}).get(src_mac)
        if known and src_ip != next(iter(list(known)), src_ip) and now - known.get(src_ip, (now,))[0] <= SOURCE_WINDOW_SECONDS:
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
        ports = [(self.arrivals.get((dpid, *key)), self.arrivals.get((dpid, *other))) for dpid in list(self.datapaths)]
        known = [(first[1], second[1]) for first, second in ports if first and second]
        return bool(known) and all(first == second for first, second in known)
