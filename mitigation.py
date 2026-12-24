"""Installs the rules against attacks, and watches what they really do on the switch."""
from dataclasses import dataclass
import time

from os_ken.controller import ofp_event
from os_ken.controller.handler import MAIN_DISPATCHER, set_ev_cls
from os_ken.ofproto import ofproto_v1_3

from limits import (
    BLOCK_SECONDS, BLOCK_TAKES_EFFECT_SECONDS, COUNTER_REPORT_SECONDS, MAX_BLOCKS_PER_SWITCH, MAX_RENEWALS,
    MIN_RENEWED_RATE, RENEW_SECONDS, SLOW_PACKETS_PER_SECOND, STATS_TIMEOUT_SECONDS, say)
from reporting import Event
import switch_rules
from switch_rules import (
    BLOCK_PRIORITY, CARD_PRIORITY, COUNT, FORGED_PRIORITY, FORWARD, IPV4, LIMITS, SECURITY, SLOW_PRIORITY, SYN_PRIORITY)


@dataclass
class Block:
    """A rule on one switch that drops or limits an attack."""
    event: Event
    dpid: int
    name: tuple    # What it stops
    message: dict  # The rule itself, to send it again
    seconds: int
    sent: float
    meter: int = None       # A rule with a meter only drops what is above the limit
    confirmed: float = None  # When the switch has said that it is installed
    renewals: int = 0
    counted: tuple = None   # Last counters of the switch: packets, bytes, time
    dropped: tuple = (0, 0)  # Last number of packets and bytes that were dropped. Different from "counted" with a meter
    earlier: tuple = (0, 0)  # Dropped before the counters have started again
    rate: float = 0         # Packets per second that arrive at the rule
    is_dropping: bool = False
    last_drop: float = None  # When its counter has grown the last time
    reported: float = 0
    flow: object = None     # The flow that it drops, if it is only one
    free: frozenset = frozenset()  # Flows that a limit does not affect


class Mitigation:
    """The part of the controller that blocks. It uses the attributes of DDoSDetectionController."""
    def _was_just_blocked(self, dpid, flow):
        sent = max(self.blocks.get((dpid, (flow.port, *flow.rule, only_syn)), -BLOCK_SECONDS) for only_syn in (False, True))
        return time.monotonic() - sent < BLOCK_TAKES_EFFECT_SECONDS

    # Blocks one direction of one conversation, not everything the source sends. The replies of
    # the attacked server look like an attack too, so blocking its address would make the
    # server unreachable for everyone, which is exactly what the attacker wants.
    # only_syn: stop new TCP connections, but keep those that exist. Many users can share one address.
    def _block_flow(self, datapath, port, event, flow, seconds, only_syn=False):
        src_mac, src_ip, dst_ip, protocol = flow.rule
        name = (port, *flow.rule, only_syn)
        if time.monotonic() - self.blocks.get((datapath.id, name), -BLOCK_SECONDS) < BLOCK_TAKES_EFFECT_SECONDS:
            return  # These packets were counted before the block took effect
        self.blocks[(datapath.id, name)] = time.monotonic()
        # Rule: Catch packets of this host, arriving at this port, from this Source IP to this Destination IP.
        match = {"in_port": port, "eth_type": IPV4, "eth_src": src_mac, "ipv4_src": src_ip, "ipv4_dst": dst_ip, "ip_proto": protocol}
        if only_syn:
            match["tcp_flags"] = switch_rules.SYN
            if self.policy.port(datapath.id, port).kind == "host":
                del match["ipv4_src"]  # Nobody else is behind this port, so a new source address does not help
        self._block(datapath, event, {key: value for key, value in match.items() if value is not None}, seconds=seconds, name=name, flow=flow)
        say(f"[🛡️ DEFENSE] Attack from IP {event.src_ip} ({event.src_mac}) to {event.dst_ip} "
            f"{'only reported' if self.monitor_only else f'BLOCKED for {seconds} seconds'}! ({event.reason})")

    # Installs a rule that drops a flood. With a meter it only drops what is above the limit.
    def _block(self, datapath, event, match, priority=BLOCK_PRIORITY, seconds=BLOCK_SECONDS, name=(), is_limit=False, flow=None,
               free=frozenset(), packets_per_second=SLOW_PACKETS_PER_SECOND):
        dpid = datapath.id
        if self.monitor_only:
            event.states[dpid] = "monitor"
            return
        # A rule with the same match replaces the old one
        for key in [key for key, old in list(self.rules.items()) if key[0] == dpid and
                    (old.message["priority"], old.message["match"]) == (priority, match)]:
            self.rules.pop(key, None)
        # Rules against network cards must not use up those against floods
        others = [block.message["priority"] for key, block in list(self.rules.items()) if key[0] == dpid]
        if len(others) >= MAX_BLOCKS_PER_SWITCH or priority == CARD_PRIORITY and others.count(CARD_PRIORITY) >= MAX_BLOCKS_PER_SWITCH / 2:
            event.states[dpid] = "failed"
            return
        number, meter = next(self.block_numbers), None
        if not is_limit or not self._can(dpid, "meters"):  # Without meters, it drops everything. The exceptions for known users still work.
            instructions = switch_rules.drop(datapath)
        else:  # A meter that no other rule uses, because a new one deletes the rules of the old one
            used = {block.meter for block in list(self.rules.values()) if block.dpid == dpid}
            numbers = (switch_rules.meter_number(switch_rules.TARGET_METER, n) for n in range(1, MAX_BLOCKS_PER_SWITCH + 2))
            meter = next(number for number in numbers if number not in used)
            switch_rules.set_meter(datapath, meter, packets_per_second, is_new=True)
            instructions = switch_rules.metered(datapath, meter, switch_rules.go_to(datapath, COUNT))
        cookie = switch_rules.BLOCK_COOKIE | number & 0xFFFFFFFF
        block = Block(event, dpid, name, {
            "table": {FORGED_PRIORITY: FORWARD, SLOW_PRIORITY: LIMITS, SYN_PRIORITY: LIMITS}.get(priority, SECURITY), "priority": priority, "match": match, "instructions": instructions,
            "cookie": cookie, "hard_timeout": seconds, "flags": datapath.ofproto.OFPFF_SEND_FLOW_REM}, seconds, time.monotonic(), meter, flow=flow, free=free)
        self.rules[(dpid, cookie)] = block
        event.states[dpid] = "pending"
        self._send_block(datapath, block)

    # A switch reports only problems with a rule. A barrier with the same transaction ID makes it
    # answer in any case: first the error, if there is one, and then "everything before is done".
    def _send_block(self, datapath, block):
        mod = switch_rules.add(datapath, **block.message)
        barrier = datapath.ofproto_parser.OFPBarrierRequest(datapath)
        with self.xid_lock:  # Several threads take numbers, and OS-Ken does not protect that
            while mod.xid is None or (datapath.id, mod.xid) in self.unconfirmed:
                mod.xid = None
                datapath.set_xid(mod)
            self.unconfirmed[(datapath.id, mod.xid)] = block
        barrier.set_xid(mod.xid)
        if False in (datapath.send_msg(mod), datapath.send_msg(barrier)):  # The connection has just ended
            self._confirm(datapath.id, mod.xid, "failed")

    def _confirm(self, dpid, xid, state):
        block = self.unconfirmed.pop((dpid, xid), None)
        if block is None:
            return None
        if state == "installed":
            is_first = block.confirmed is None
            block.confirmed = time.monotonic()
            if is_first:
                self._set_state(block, "limited" if block.meter else "installed")
        else:
            self._end_block(block, state)
        return block.event

    def _set_state(self, block, state):
        if block.event.states.get(block.dpid) != state:
            block.event.states[block.dpid] = state
            self._report(block.event)

    # state: why a rule is not there any more
    def _end_block(self, block, state):
        self.rules.pop((block.dpid, block.message["cookie"]), None)
        datapath = self.datapaths.get(block.dpid)
        others = [other.free for other in list(self.rules.values()) if other.dpid == block.dpid]
        for key in block.free if datapath else ():
            if not any(key in free for free in others):  # Otherwise it would also be an exception from the next limit
                switch_rules.end_exception(datapath, block.message["match"]["in_port"], key)
        if state != "expired" or not any(other.event is block.event and other.dpid == block.dpid for other in list(self.rules.values())):
            block.event.states[block.dpid] = state
        if state == "expired" and block.name[:1] == ("slow",):
            self.ended_limits[(block.dpid, block.name)] = (time.monotonic(),)
        self._report(block.event)

    # Compares what the switch really has with what it should have. Its counters show whether a block drops anything.
    # requested: when the switch was asked. An older answer does not know a new rule yet.
    def _check_blocks(self, datapath, stats, requested, received):
        found = {stat.cookie: stat for stat in stats if switch_rules.is_block(getattr(stat, "cookie", 0))}
        for (dpid, cookie), block in list(self.rules.items()):
            if dpid != datapath.id:
                continue
            age = received - block.sent
            stat = found.get(cookie)
            if stat is not None:
                self._count_block(block, stat.packet_count, stat.byte_count, received)
                is_running = block.rate >= max(MIN_RENEWED_RATE, (block.event.rate or 0) / 2)
                if is_running and not block.meter and block.seconds == BLOCK_SECONDS and age >= BLOCK_SECONDS - RENEW_SECONDS and block.renewals < MAX_RENEWALS:
                    self._renew(datapath, block)
            elif age >= block.seconds - 1:
                self._end_block(block, "expired")  # Its last message was lost
            elif block.confirmed is not None and requested > block.confirmed:
                self._end_block(block, "missing")
                say(f"[!] Switch {dpid} has lost the block of {block.event.src_ip or block.event.src_mac or 'a port'}")
            elif block.confirmed is None and age > STATS_TIMEOUT_SECONDS:
                self._end_block(block, "failed")
        self._release_victims(datapath, received)

    # If both sides of a conversation have been stopped, the truth is visible now. Whoever only answers has fallen silent,
    # because hardly anything arrives any more. The attacker goes on.
    def _release_victims(self, datapath, now):
        dropping = [block for block in list(self.rules.values()) if block.is_dropping and block.rate >= MIN_RENEWED_RATE]
        for block in list(self.rules.values()) if dropping else ():
            if block.dpid != datapath.id or block.confirmed is None or now - block.confirmed < BLOCK_TAKES_EFFECT_SECONDS:
                continue
            is_pair = block.name[2:3] == ("pair",)  # A limit for everything between two network cards
            name, before = (block.dpid, block.name), block.flow.rate if block.flow else block.event.rate or 0
            if not (block.flow or is_pair) or block.is_dropping and block.rate >= before / 10:
                continue
            if is_pair and any(other.flow and other.dpid == block.dpid and other.flow.key[:2] == block.name[3:5] and other.is_dropping for other in dropping):
                continue  # Its packets do not get as far as this limit, because they are blocked already
            # Only once, and not because of packets from its own port: an attacker could send the other direction itself
            port = block.message["match"]["in_port"]
            if now - self.released.get(name, (-BLOCK_SECONDS,))[0] < BLOCK_SECONDS or not any(
                    self._stops_the_other_side(other, block) for other in dropping if (other.dpid, other.message["match"]["in_port"]) != (block.dpid, port)
                    # A flood that had ended before does not become an answer to the next one
                    and (block.last_drop or block.sent) >= (other.confirmed or other.sent) - self.window):
                continue
            self.released[name] = (now,)
            switch_rules.delete(datapath, block.message["cookie"], table=block.message["table"])
            self.blocks.pop(name, None)
            if block.flow:
                self.caught.pop((block.dpid, port, block.flow.key[0]), None)
            block.event.kind = "reply"
            self._end_block(block, "expired")
            with self.attack_lock:  # The next one is a flood of its own
                for key in [key for key, event in self.known_attacks.items() if event is block.event]:
                    del self.known_attacks[key]

    # Returns True if a block stops what this sender could have answered, or somebody else who has used its address. Then the
    # target has sent its answers to this sender, which refused them.
    def _stops_the_other_side(self, other, block):
        src_mac, dst_mac = block.flow.key[:2] if block.flow else block.name[3:5]
        if other.flow:
            return other.flow.rule[1:] in (block.flow.opposite[2:], block.flow.key[2:]) if block.flow else other.flow.key[:2] == (dst_mac, src_mac)
        if other.name[2:3] == ("pair",):
            return other.name[3:5] == (dst_mac, src_mac)
        return other.name[:1] == ("slow",) and (other.dpid, other.name[1]) == self.homes.get(dst_mac)

    # The flood goes on. Without this it would get through until it is measured again.
    def _renew(self, datapath, block):
        block.renewals += 1
        block.sent = now = time.monotonic()
        block.event.ends = now + block.seconds
        if block.name[:1] == ("forged",):
            self.blocked_hosts[(block.dpid, *block.name[1:])] = now + block.seconds
        if (block.dpid, block.name) in self.blocks:
            self.blocks[(block.dpid, block.name)] = now
        self._send_block(datapath, block)

    def _count_block(self, block, packets, size, when):
        last = block.counted or (0, 0, block.sent)
        if packets < last[0] or size < last[1]:  # The counters have started again
            last = (0, 0, last[2])
        block.rate = (packets - last[0]) / max(when - last[2], 0.5)
        block.counted = (packets, size, max(when, last[2]))
        if block.meter:
            return  # These are all packets. The meter knows how many it has dropped.
        self._note_dropped(block, packets, size, when)
        if block.confirmed is not None:
            self._set_state(block, "dropping" if block.is_dropping else "installed")

    def _note_dropped(self, block, packets, size, when):
        if packets < block.dropped[0] or size < block.dropped[1]:
            block.earlier = (block.earlier[0] + block.dropped[0], block.earlier[1] + block.dropped[1])
            block.dropped = (0, 0)
        block.is_dropping = packets > block.dropped[0]
        block.dropped = (packets, size)
        if block.is_dropping:  # The attack goes on
            block.last_drop = when
            block.event.last_seen = max(block.event.last_seen, when)
        total = (block.earlier[0] + packets, block.earlier[1] + size)
        key = (block.dpid, block.message["cookie"])
        if total != block.event.dropped.get(key, (0, 0)):
            block.event.dropped[key] = total
            if time.monotonic() - block.reported >= COUNTER_REPORT_SECONDS:
                block.reported = time.monotonic()
                self._report(block.event)

    @set_ev_cls(ofp_event.EventOFPMeterStatsReply, MAIN_DISPATCHER)
    def _meter_stats_handler(self, ev):
        meters = {block.meter: block for block in list(self.rules.values()) if block.meter and block.dpid == ev.msg.datapath.id}
        for stat in ev.msg.body:
            if stat.meter_id in meters and stat.band_stats:
                self._note_dropped(meters[stat.meter_id], stat.band_stats[0].packet_band_count, stat.band_stats[0].byte_band_count,
                                   time.monotonic())

    # The switch tells when a block ends, and how many packets it has dropped in total
    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_removed_handler(self, ev):
        msg = ev.msg
        block = self.rules.get((msg.datapath.id, msg.cookie))
        if block is None:
            return
        self._count_block(block, msg.packet_count, msg.byte_count, time.monotonic())
        self._end_block(block, "expired" if msg.reason == msg.datapath.ofproto.OFPRR_HARD_TIMEOUT else "missing")

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply_handler(self, ev):
        self._confirm(ev.msg.datapath.id, ev.msg.xid, "installed")

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def _error_handler(self, ev):
        msg = ev.msg
        dpid = msg.datapath.id
        if (msg.type, msg.code) in ((ofproto_v1_3.OFPET_METER_MOD_FAILED, ofproto_v1_3.OFPMMFC_METER_EXISTS),
                                    (ofproto_v1_3.OFPET_METER_MOD_FAILED, ofproto_v1_3.OFPMMFC_UNKNOWN_METER)):
            return  # Expected, see set_meter
        what = self.optional.pop((dpid, msg.xid), None)
        if what:
            if self._can(dpid, what):
                self.without.add((dpid, what))
                say(f"[!] Switch {dpid} does not support {what}")
                self._send_setup(msg.datapath)  # The controller has to do it instead
            return
        refused = self.unconfirmed.get((dpid, msg.xid))
        event = self._confirm(dpid, msg.xid, "failed")
        say(f"[!] Switch {dpid} reports error type {msg.type}, code {msg.code}"
            + (f": the block of {event.src_ip or event.src_mac} is NOT installed" if event else ""))
        if msg.type == ofproto_v1_3.OFPET_METER_MOD_FAILED:
            # The same error has two meanings, and the refused message tells which: the switch refuses a meter, or a rule names
            # one that the switch has lost
            if refused is None and msg.data[1:2] == bytes([ofproto_v1_3.OFPT_FLOW_MOD]):
                if self._can(dpid, "meters"):
                    self.limited_ports = {key for key in self.limited_ports if key[0] != dpid}  # Sent again with the next packets
            else:
                self.without.add((dpid, "meters"))
        if refused and refused.meter:
            self.without.add((dpid, "meters"))
            for key in refused.free:  # They have ended with the first attempt
                msg.datapath.send_msg(switch_rules.exception(msg.datapath, refused.message["match"]["in_port"], key))
            self._block(msg.datapath, event, refused.message["match"], refused.message["priority"], name=refused.name, free=refused.free)
            self._report(event)
        if event and event.kind == "forged":  # Its packets still arrive, so check them again
            for host in [h for h in self.blocked_hosts if h[0] == dpid and h[2] == event.src_mac]:
                del self.blocked_hosts[host]
