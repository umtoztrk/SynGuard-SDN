# --- REQUIRED LIBRARIES ---
from os_ken.base import app_manager  # Imports OS-Ken's base application class.
from os_ken.controller import ofp_event  # Required to catch events coming from the switch.
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls  # Determines at which stages events are listened to.
from os_ken.ofproto import ofproto_v1_3  # Indicates we will use OpenFlow 1.3 protocol.
from os_ken.lib.packet import ethernet, arp, ipv4, vlan  # Used to open and read network packets (Ethernet, IP).
from os_ken.lib import hub  # Used to run infinite loops (threads) in the background.
import time  # Used to notice when a switch does not answer.
import requests  # Used to send data to the AI API (FastAPI).
from collections import Counter, defaultdict, deque
from ipaddress import IPv4Address
import itertools
import os
from pathlib import Path
import random
import ssl
import struct
import sys
import threading
from os_ken.controller.controller import CONF
from control_channel import host_key
from detection import UDP_COUNTERS, Detection
from event_store import EventStore
import fast_openflow
from limits import (
    BLOCK_SECONDS, BUSY_SECONDS, CARD_SECONDS, ENTRY_SECONDS, ERROR_PAUSE_SECONDS, EVALUATING, EVENTS_PER_REPORT, FORGET_SWITCH_SECONDS, IDLE_SECONDS,
    IPV6_PACKETS_PER_SECOND, IPV6_SETTINGS, LOAD_SECONDS, MAX_ARP_PER_SECOND, MAX_BROADCASTS_PER_SECOND, MAX_CARD_BLOCKS, MAX_COPIES_PER_SECOND,
    MAX_KNOWN_HOSTS, MAX_MEASUREMENTS, MAX_NEW_HOSTS_PER_PORT, MAX_PACKETS_PER_SECOND_AND_PORT, MAX_PACKETS_WHILE_BUSY,
    MAX_PACKETS_WITHOUT_RULE, MAX_ROUTER_CARDS, MAX_SOURCES_PER_HOST, MAX_WAITING_PACKETS, MOVE_SECONDS, NEXT_CARD_SECONDS,
    OFTEN_SECONDS, SOURCE_WINDOW_SECONDS, STATS_TIMEOUT_SECONDS, THREAD_SWITCH_SECONDS, WAITING_SECONDS, is_group_address, say)
from mitigation import Mitigation
from network_policy import DEFAULTS, load_policy
from reporting import Reporting
from telemetry.counter_consistency import MARGIN as COUNTER_MARGIN
from telemetry.poll_timing import PollTiming
from telemetry.poll_trace import PollTrace
import slow_floods
import switch_rules
from switch_rules import (
    ARP, CARD_PRIORITY, COUNT, FORGED_PRIORITY, FORWARD, FORWARD_COOKIE, FORWARD_PRIORITY, IPV4, IPV6,
    IPV6_PRIORITY, KNOWN_COOKIE, KNOWN_PRIORITY, LIMIT_COOKIE, LIMIT_PRIORITY, LIMITS, OWN_CARD_PRIORITY, SECURITY,
    SETUP_COOKIE, TO_CONTROLLER, WATCH_COOKIE, WIDE_PRIORITY)
from telemetry.feed import Feed, read_parts

VLAN_TAGS = (0x8100, 0x88A8)


# What the limits of a port count separately
CONVERSATIONS, ARP_PACKETS, BROADCASTS = "new conversations", "ARP packets", "broadcasts or packets to unknown targets"
COPIES = "a limit for copies to the controller"  # What a switch may not support


# Reads only the headers that are needed. The general parser of OS-Ken also opens TCP, and a single
# packet with a TCP option of length 0 keeps it in an endless loop, which stops the whole controller.
def read_headers(data):
    """Returns the Ethernet header, the type of the content behind a VLAN tag, and the IPv4 or ARP header."""
    eth = kind = header = None
    try:
        eth, _, rest = ethernet.ethernet.parser(data)
        kind = eth.ethertype
        if kind in VLAN_TAGS:  # Not a second one: a switch does not look behind that, so no rule would match
            tag, _, rest = vlan.vlan.parser(rest)
            kind = tag.ethertype
        if kind == IPV4:
            header = ipv4.ipv4.parser(rest)[0]
            if header.version != 4 or header.header_length < 5:
                header = None
        elif kind == ARP:
            header = arp.arp.parser(rest)[0]
    except (struct.error, ValueError, IndexError, AssertionError):
        pass  # A broken header. It is treated like an unknown protocol.
    return eth, kind, header


def configure_openflow(env):
    """Enable exactly one listener. Only a loopback lab may use plaintext."""
    host = IPv4Address(env.get("OPENFLOW_HOST", "127.0.0.1"))
    if host.is_unspecified or host.is_multicast or host.is_reserved:
        raise ValueError("OPENFLOW_HOST must be a specific management or loopback IPv4 address")
    cert, key, ca = (env.get(name) for name in ("OPENFLOW_CERT", "OPENFLOW_KEY", "OPENFLOW_CA"))
    tls = not host.is_loopback or any(value is not None for value in (cert, key, ca))
    if tls:
        if not all((cert, key, ca)):
            raise ValueError("Mutual TLS requires OPENFLOW_CERT, OPENFLOW_KEY and OPENFLOW_CA")
        # Validate files before OS-Ken spawns its listener. Never fall back to TCP.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key, password=b"")
        context.load_verify_locations(cafile=ca)

    # OS-Ken also listens on legacy port 6633 when both port options are unset.
    CONF.set_override("ofp_listen_host", str(host))
    CONF.set_override("ofp_tcp_listen_port", None if tls else 6653)
    CONF.set_override("ofp_ssl_listen_port", 6653 if tls else None)
    CONF.set_override("ctl_cert", cert)
    CONF.set_override("ctl_privkey", key)
    CONF.set_override("ca_certs", ca)
    print(f"[OpenFlow] {host}:6653 ({'mutual TLS' if tls else 'local TCP'})")

# --- MAIN CONTROLLER CLASS ---
class DDoSDetectionController(Detection, Mitigation, Reporting, app_manager.OSKenApp):
    # Specify that this controller will communicate using OpenFlow 1.3 version.
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(DDoSDetectionController, self).__init__(*args, **kwargs)
        key = host_key()
        configure_openflow(os.environ)
        fast_openflow.install()
        # "monitor" detects and reports, but never drops anything. Meant for a first test in a new network.
        mitigation = os.environ.get("MITIGATION", "block")
        if mitigation not in ("block", "monitor"):
            raise ValueError('MITIGATION must be "block" or "monitor"')
        self.monitor_only = mitigation == "monitor"
        self.started = time.monotonic()
        self.ipv6 = os.environ.get("IPV6", "forward")
        if self.ipv6 not in IPV6_SETTINGS:
            raise ValueError(f"IPV6 must be one of: {', '.join(IPV6_SETTINGS)}")
        self.policy = load_policy(os.environ.get("NETWORK_POLICY"))
        print(f"[Policy] {self.policy.source or 'none'}" + ("" if self.policy.knows_ports else
              ": nobody has told the controller where the switch ports lead, so changing and copied addresses are only partly detected"))
        print(f"[IPv6] {'forwarded' if self.monitor_only else self.ipv6}, not examined")
        print(f"[Mitigation] {'monitor only, nothing is blocked' if self.monitor_only else 'attacks are blocked'}")
        # Notes that end by themselves, see _forget_old_notes. Longer than they count, because the evaluation can be late.
        # when: the place of the time in each note. It is the last value, or the first one if the time is when it began.
        self.expiring = []

        def keep(seconds, when=-1):
            notes = {}
            self.expiring.append((notes, seconds, when))
            return notes
        self.datapaths = {}  # Stores active switches (datapaths) connected to the network.
        self.flow_stats = {}  # Per switch: previous counter values (packets/bytes/age) of each flow.
        self.measured = {}  # Per switch: the connection and the time of these values.
        self.connected = {}  # Per switch: when it connected.
        self.mac_to_port = {}  # Maps MAC addresses to their respective switch ports.
        self.home_ports = {}  # The same, but the port where each one was seen first.
        self.moved = keep(SOURCE_WINDOW_SECONDS, when=0)  # Per switch and MAC address: when it was seen on another port than the first one.
        self.sources = keep(SOURCE_WINDOW_SECONDS, when=0)  # Per switch, port and MAC address: when counting started and the IP addresses used since.
        self.known_addresses = {}  # Per switch and MAC address: the IP addresses and since when they are in use.
        # Per pair of IP addresses and protocol: which network card sent the first packet, and when a packet reached us last.
        self.openers = {}
        self.openers_lock = threading.Lock()
        # The flow that causes the traffic between a pair of IP addresses: when it was noticed last, the
        # flow, and its rate. Found by the evaluation thread (attacks) or from a backlog (arriving_floods).
        self.attacks = {}
        self.arriving_floods = {}
        # Per sender, pair of IP addresses, and kind of excuse: whose floods it was an echo of, and since when.
        self.excused = {}
        self.blocks = {}  # Per switch and block rule: when it was sent.
        self.rules = {}  # Per switch and cookie: the Block that is installed there.
        # Not from 1, because blocks of the last run may still be on the switches
        self.block_numbers = itertools.count(random.getrandbits(31))
        self.active = {}  # Per switch: the conversations that have a rule.
        self.rule_counts = {}  # Per switch: how many rules it has for the packets of each port.
        self.young_rules = {}  # Per switch: conversations whose rule may be missing in the next answer, when it was sent, and the port.
        # Per switch, port, and whether they start conversations: since when counted, and the packets.
        self.without_rule = keep(SOURCE_WINDOW_SECONDS, when=0)
        # Per sender and receiver of packets that reached us: when they entered the network last, at which switch and
        # port first, how many we have passed on at each switch where they entered, and how many of those each
        # switch has shown us since.
        self.entries = keep(ENTRY_SECONDS, when=0)
        self.arrivals = {}  # Per switch and flow: when its rule was installed, and at which port its packets arrive.
        self.caught = {}  # Per switch, port and MAC address: until when it may not use new IP addresses.
        self.installed = keep(WAITING_SECONDS, when=0)  # Per switch and flow: when its rule was installed and the packets handled since.
        self.new_hosts = keep(SOURCE_WINDOW_SECONDS, when=0)  # Per switch and port: when counting started and the new hosts seen since.
        self.blocked_hosts = {}  # Per switch, port and MAC address: until when new addresses are ignored.
        self.limited_ports = set()  # Switch and port, if the rate of its packets to the controller is limited.
        self.next_cleanup = 0
        self.packet_ins = deque([(time.monotonic(), 0)], maxlen=12)  # Now and then: the time, and all packets that have reached us.

        # Only for ports in the network policy
        self.cards = {}  # Per switch and port: its network cards, since when, and when each was heard last.
        self.homes = {}  # Per MAC address: the switch and port where it is connected.
        self.while_busy = {}  # Per port, while the controller cannot keep up: start of this second, packets, full seconds before.
        self.claims = {}  # Per port and MAC address: since when it is used there, although it belongs to another port.
        self.floods = keep(2 * BLOCK_SECONDS)  # Per rule of _slow_names: when floods were found and from which network card, and the last time.
        self.flags = keep(3 * STATS_TIMEOUT_SECONDS)  # Per switch and port: when measured, and its TCP connection attempts and refusals per second.
        self.opened = keep(3 * STATS_TIMEOUT_SECONDS)  # Per switch and port: the most connection attempts per second lately, and when.
        self.loads = {}  # Per switch: when measured, and per target the small packets per second of each sender there.
        self.suspects = keep(3 * STATS_TIMEOUT_SECONDS)  # Per flow: how many small answers it seems to cause at another switch, its rate there, and when.
        self.icmp_replies = keep(3 * STATS_TIMEOUT_SECONDS)  # Per switch: connection, directly matched pairs in the last sample, time.
        self.burst_samples = keep(3 * STATS_TIMEOUT_SECONDS)  # One bounded snapshot per switch, advisory only.
        self.burst_silence = keep(3 * STATS_TIMEOUT_SECONDS)  # Rules present with unchanged byte and packet counters.
        self.slow_floods = slow_floods.Rule()  # These twelve are only for warnings. This one forgets by itself.
        self.slow_attempts = slow_floods.Attempts()
        self.port_flags = {}  # Per switch and port in its last answer: how many TCP connections per second it opens, ends and refuses.
        self.other_packets = {}  # The same for its TCP packets without any of these three flags, if the switch counts them.
        self.ignored = keep(SOURCE_WINDOW_SECONDS)  # Per switch and port: when the controller has ignored a new conversation.
        self.udp = {}  # Per switch in its last answer: the counters of udp_counter, the rules of UDP conversations, and for how many seconds.
        self.router_cards = {}  # Per switch and router port: the network cards there.
        # Per switch and router port: how many new conversations with UDP the controller has passed on, and how many packets came to it, since its start.
        # Only the thread for packets writes the first. The second is the first at the time of the answer that is judged, because answers may wait. The
        # third is from the answer before, and how many packets came in the time before that. Only the thread for counters writes these two.
        self.router_counts, self.router_packets, self.router_packets_before = {}, {}, {}
        self.router_answers = {}  # Per switch and router port in its last answer: UDP packets per second that came back for new conversations.
        self.stopped_attempts = keep(BLOCK_SECONDS)  # Per switch and port: when its connection attempts were a flood that is blocked or limited.
        self.xid_lock = threading.Lock()  # For the numbers of messages, which three threads take
        # Per switch, port and pair of IP addresses: its connection attempts and refusals, when, and all of its packets.
        self.exact_flags = {}
        self.exact_since = keep(BLOCK_SECONDS)  # For the same: when the switch got counters for it.
        self.ended_limits = keep(BLOCK_SECONDS)  # Per switch and what was limited: when the limit has ended.
        self.often = keep(OFTEN_SECONDS)  # Per port and target: who was new there with packets that nobody answers, and when.
        self.intervals = {}  # Per switch: seconds between its last two measurements.
        self.window = LOAD_SECONDS  # Measurements belong together within this time.
        self.was_forged = keep(3 * STATS_TIMEOUT_SECONDS)  # Per flow: when somebody has used the address of its receiver the last time.
        self.was_caused = keep(3 * STATS_TIMEOUT_SECONDS)  # Per flow: when its sender got something for it the last time.
        self.usual = keep(5 * BLOCK_SECONDS)  # Per switch, target and sender: how much it sends when there is no flood, and when that was.
        self.released = keep(BLOCK_SECONDS)  # Per switch and what was blocked: when the block was removed, because the sender is a victim.
        self.attackers = keep(3 * STATS_TIMEOUT_SECONDS)  # Per flow that has certainly started a flood: how fast it was, and when.
        self.patience = keep(2 * BLOCK_SECONDS)  # Per network card and pair of IP addresses: when it got time because it may be a victim.
        self.owners = (None, {})  # The network card that has used an IP address first, and when this was calculated.
        self.clock = time.monotonic()  # When the counters that are judged now have arrived.
        self.shared = keep(3 * STATS_TIMEOUT_SECONDS)  # Per flow: how many packets other network cards send with the same IP address, and when.
        self.noticed = keep(3 * STATS_TIMEOUT_SECONDS)  # What seems to be wrong with a flow: when it was noticed first and last.

        # Not every switch can do everything
        self.prepared = set()  # Switches that have got rid of the rules of an older version.
        self.optional = {}  # Per switch and transaction ID: what does not work if this rule is refused.
        self.without = set()  # Switch and what it does not support.
        
        # Waiting for the AI takes time. Doing that in the event handlers would hold up new
        # connections, and during a flood the controller fell more than a minute behind. The
        # handlers only put the counters into this queue, and a separate thread evaluates them.
        self.stats_queue = hub.Queue()
        self.stats_requested = {}  # Per switch: when its counters were requested, or EVALUATING.
        self.stats_lock = threading.Lock()  # For stats_requested and answers
        self.answers = {}  # Per switch: the parts that have arrived for each request (transaction ID).
        self.asked = {}  # Per switch: when each of these requests was sent.
        self.port_polls = {}  # One outstanding port request per switch.
        self.poll_timing = PollTiming()
        self.poll_trace = PollTrace()
        self.port_samples = {}  # Immutable snapshots of the latest four replies.
        self.deferred_at = keep(BLOCK_SECONDS, when=0)
        # Only local host ports can trigger the model's ingress cross-check.
        # A default of "host" also covers ports not yet announced by a switch.
        self.host_switches = frozenset(dpid for (dpid, _), p in self.policy.ports.items() if p.kind == "host")
        self.check_ingress = not self.monitor_only and (self.policy.other_ports.kind == "host" or bool(self.host_switches))
        self.ai_session = self._ai_session(key)  # Reuses one connection to the AI API.
        self.ai_works = True
        self.ai_pause_ends = 0

        # What the dashboard shows and stores. A separate thread sends it, so that a slow
        # dashboard does not hold up the detection.
        self.attack_lock = threading.Lock()
        self.known_attacks = {}  # Per attack: the event it was reported as.
        self.unconfirmed = {}  # Per switch and transaction ID: the event of a block rule without an answer yet.
        self.reports = hub.Queue()
        # What the dashboard has not stored yet. It survives a restart.
        self.unsent = EventStore(os.environ.get("EVENT_STORE", Path(__file__).with_name("controller_data") / "events.db") or None, say)
        self.measurements = deque(maxlen=MAX_MEASUREMENTS)
        self.something_new = threading.Event()
        self.events_per_report = EVENTS_PER_REPORT
        self.retry_seconds = 0
        self.uncounted = set()  # Switches that cannot count packets.
        self.report_session = self._ai_session(key)
        self.telemetry = self._start_telemetry(os.environ)  # None, unless somebody records a data set
        if self.telemetry and self.telemetry.records_polls and os.environ.get("SYNGUARD_DRAIN") == "1":
            from telemetry.shutdown import drain
            threading.Thread(target=drain, args=(self, sys.stdin.buffer, say),
                             name="telemetry-shutdown", daemon=True).start()

        # Starts the background threads to collect and evaluate intelligence upon controller startup.
        self.monitor_thread = hub.spawn(self._forever, self._monitor)
        self.evaluation_thread = hub.spawn(self._forever, self._evaluate_next)
        self.store_thread = hub.spawn(self._forever, self._store_reports)
        self.report_thread = hub.spawn(self._forever, self._send_reports)

    def _start_telemetry(self, env):
        parts = read_parts(env.get("TELEMETRY"))
        if not parts:
            return None
        try:
            feed = Feed(parts, env.get("TELEMETRY_FOLDER"), {
                "policy": self.policy.content, "policy_name": self.policy.source, "ipv6": self.ipv6,
                "mitigation": "monitor" if self.monitor_only else "block"}, say)
        except OSError as e:  # A recording is never a reason to leave the network without its protection
            say(f"[!] No telemetry: {e}")
            return None
        print(f"[Telemetry] {', '.join(sorted(parts))}")
        return feed

    @staticmethod
    def _ai_session(key):
        session = requests.Session()
        session.trust_env = False
        session.headers["X-Controller-Key"] = key
        return session

    @staticmethod
    def _forever(work):
        while True:
            try:
                work()
            except Exception as e:  # One bad answer must not end the detection
                say(f"[!] Error in {work.__name__}: {type(e).__name__}: {e}")
                hub.sleep(ERROR_PAUSE_SECONDS)

    # ==========================================
    # 1. INITIAL SWITCH CONNECTION (TABLE-MISS)
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath  # Get the ID of the connected switch.
        if getattr(ev.msg, "n_tables", 254) <= FORWARD:
            self.without.add((datapath.id, "four tables"))
            say(f"[!] Switch {datapath.id} has only {ev.msg.n_tables} tables. It cannot work with this controller.")
        for key in [key for key in list(self.optional) if key[0] == datapath.id]:
            self.optional.pop(key, None)  # Nobody will refuse what was sent over the last connection
        # The lowest rule says: "Ask me about everything you don't know."
        is_first = datapath.id not in self.prepared
        if is_first:
            switch_rules.forget_ipv6(datapath)
        self._send_setup(datapath)
        if is_first:
            self.prepared.add(datapath.id)
            switch_rules.clean(datapath, self.monitor_only)

    def _send_setup(self, datapath):
        rules, native = switch_rules.setup(datapath, self.monitor_only, self.ipv6, self._can(datapath.id, "forwarding by itself"))
        for rule in rules:
            datapath.send_msg(rule)
        self._send_optional(datapath, native, "forwarding by itself")
        # Only copies can be limited. Otherwise the controller passes on what it gets, and a limit of an earlier monitor mode has to go.
        rate = MAX_COPIES_PER_SECOND if self._forwards_by_itself(datapath.id) else None
        self._send_optional(datapath, switch_rules.limit_copies(datapath, rate), COPIES)

    def _can(self, dpid, what):
        return (dpid, what) not in self.without

    # In monitor mode the switch does not need the controller to forward a packet, if it supports that
    def _forwards_by_itself(self, dpid):
        return self.monitor_only and self._can(dpid, "forwarding by itself")

    # Rules that not every switch understands. An error message says so later, see _error_handler.
    def _send_optional(self, datapath, rules, what):
        for rule in rules if self._can(datapath.id, what) else ():
            with self.xid_lock:
                datapath.set_xid(rule)
                self.optional[(datapath.id, rule.xid)] = what
            datapath.send_msg(rule)

    # Counters for a port. They only count, so monitor mode has them as well.
    def _prepare_port(self, datapath, port):
        place = self.policy.port(datapath.id, port)
        if port > switch_rules.MAX_PORT or place.kind == "switch":
            return
        flags, ends, others, ipv6 = switch_rules.counters(datapath, port, self.monitor_only or self.ipv6 != "drop")
        self._send_optional(datapath, flags, "TCP flags")
        self._send_optional(datapath, ends, "counters for the end of connections")  # These two are only for warnings, so the first must not depend on them
        self._send_optional(datapath, others, "counters for other TCP packets")
        if self.telemetry and self.telemetry.asks_for_more:
            self._send_optional(datapath, switch_rules.telemetry_counters(datapath, port), "counters of the telemetry")
        for rule in ipv6:
            datapath.send_msg(rule)
        if self.ipv6 == "limit" and not self.monitor_only:
            meter = switch_rules.meter_number(switch_rules.IPV6_METER, port)
            switch_rules.set_meter(datapath, meter, IPV6_PACKETS_PER_SECOND)
            datapath.send_msg(switch_rules.add(datapath, LIMITS, IPV6_PRIORITY, {"in_port": port, "eth_type": IPV6},
                                               switch_rules.metered(datapath, meter, switch_rules.go_to(datapath, COUNT)), SETUP_COOKIE))
        if place.kind == "router":  # Last, so that the others come first if the table of the switch is small
            self._count_udp(datapath, port)

    # What a router port sends and what goes to its network cards. A packet from one router to another counts for both.
    def _count_udp(self, datapath, port, card=None):
        ports = self.router_cards.setdefault(datapath.id, {})
        mine, others = ports.setdefault(port, set()), [other for other in ports if other != port]
        if card:
            mine.add(card)
            wanted = [] if len(mine) > MAX_ROUTER_CARDS else [(None, card), *((other, card) for other in others)]
        else:  # The port is new, or the switch has connected again
            wanted = [(port, None), *((None, card) for card in mine), *((port, card) for other in others for card in ports[other])]
            for service in self.policy.services:
                if service.protocol == slow_floods.UDP:
                    self._send_optional(datapath, switch_rules.uncounted_udp(datapath, service), UDP_COUNTERS)
        self._send_optional(datapath, [switch_rules.udp_counter(datapath, *one) for one in wanted], UDP_COUNTERS)

    # Limits how fast the packets of one port reach the controller. If the switch does not support meters,
    # it refuses this, and the rule for all ports with priority 0 is used as before.
    def _limit_port(self, datapath, port):
        self.limited_ports.add((datapath.id, port))
        if port > datapath.ofproto.OFPP_MAX:
            return  # The switch itself. Its number is not allowed for a meter.
        for kind, rate, priority, match in ((switch_rules.PORT_METER, MAX_PACKETS_PER_SECOND_AND_PORT, LIMIT_PRIORITY, {}),
                                            (switch_rules.ARP_METER, MAX_ARP_PER_SECOND, switch_rules.ARP_PRIORITY, {"eth_type": ARP}),
                                            (switch_rules.BROADCAST_METER, MAX_BROADCASTS_PER_SECOND, switch_rules.BROADCAST_PRIORITY, {"eth_dst": switch_rules.EVERYONE})):
            meter = switch_rules.meter_number(kind, port)
            switch_rules.set_meter(datapath, meter, rate)
            datapath.send_msg(switch_rules.add(datapath, FORWARD, priority, {"in_port": port, **match}, self._to_controller(datapath, meter), LIMIT_COOKIE))

    # Instructions that send a packet to the controller, limited by a meter if one is given.
    @staticmethod
    def _to_controller(datapath, meter=None):
        send = switch_rules.output(datapath, TO_CONTROLLER)
        return [send] if meter is None else switch_rules.metered(datapath, meter, send)

    # ==========================================
    # 2. TRACK SWITCH STATES (ALIVE/DEAD)
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        # If the switch is alive and ready for data communication, add it to the dictionary.
        if ev.state == MAIN_DISPATCHER:
            old = self.datapaths.get(datapath.id)
            if old is not None and old is not datapath and hasattr(old, "send"):
                # OS-Ken ends the threads of a lost connection only when something is sent. Nobody would do that any
                # more, so with every interruption two threads would wait for ever.
                hub.spawn(old.send, b"", True)
            self.connected[datapath.id] = time.monotonic()
            self._replace_connection(datapath.id, datapath)
            # The switch may have lost its rules, so do not rely on what was installed before
            for notes in (self.installed, self.sources, self.new_hosts, self.blocked_hosts, self.without_rule, self.exact_since, self.exact_flags):
                for key in [key for key in list(notes) if key[0] == datapath.id]:  # The evaluation can add to them meanwhile
                    notes.pop(key, None)
            for notes in (self.rule_counts, self.active, self.young_rules):
                notes.pop(datapath.id, None)
            for port in list(getattr(datapath, "ports", ())):  # OS-Ken has asked for them already
                self._prepare_port(datapath, port)
        # If the switch is disconnected (dead) from the network, remove it from the dictionary.
        # The end of an old connection is often reported after the switch has connected again.
        # Only remove it if it is still the current connection, or nobody watches the switch.
        elif ev.state == DEAD_DISPATCHER:
            if self.datapaths.get(datapath.id) is datapath:
                self._replace_connection(datapath.id, None)

    # Whoever was connected there may appear somewhere else. The old rules would keep sending to this port
    # for as long as somebody uses them.
    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _port_status_handler(self, ev):
        msg = ev.msg
        ofproto = msg.datapath.ofproto
        here = (msg.datapath.id, msg.desc.port_no)
        if msg.reason == ofproto.OFPPR_ADD:
            self._prepare_port(msg.datapath, msg.desc.port_no)
        if msg.reason == ofproto.OFPPR_DELETE or msg.desc.state & ofproto.OFPPS_LINK_DOWN:
            # The next device at this port may be another one
            ports = self.router_cards.get(msg.datapath.id, {})
            for card in list(ports.get(msg.desc.port_no, ())):
                switch_rules.delete(msg.datapath, switch_rules.UDP_COOKIE, table=switch_rules.COUNT, eth_dst=card)
                for cards in ports.values():
                    cards.discard(card)
            for mac in list(self.cards.pop(here, {})):
                if self.homes.get(mac) == here:
                    self.homes.pop(mac, None)
                    self._forget_host(mac, is_unplugged=True)
            # Only hosts that were seen there first. Otherwise a forger could have the others forgotten.
            hosts = self.home_ports.get(msg.datapath.id, {})
            for mac in [mac for mac, port in hosts.items() if port == msg.desc.port_no]:
                self._forget_host(mac, is_unplugged=True)
                for homes in self.home_ports.values():
                    homes.pop(mac, None)

    def _replace_connection(self, dpid, current):
        with self.stats_lock:
            # Do not let the monitor start polling a new connection while we
            # are still forgetting what the previous one owed us.
            if self.datapaths.get(dpid) is not current:
                self.poll_trace.disconnect(dpid)
            if current is None:
                self.datapaths.pop(dpid, None)
            else:
                self.datapaths[dpid] = current
            self.stats_requested.pop(dpid, None)
            self.answers.pop(dpid, None)
            self.asked.pop(dpid, None)
            self.port_polls.pop(dpid, None)
            self.poll_timing.close(dpid)
            self.port_samples.pop(dpid, None)
        # The rules may be gone, so they have to be sent again
        self.limited_ports = {key for key in self.limited_ports if key[0] != dpid}
        for key in [key for key in list(self.blocks) if key[0] == dpid]:
            self.blocks.pop(key, None)
        for _, xid in [key for key in list(self.unconfirmed) if key[0] == dpid]:
            self._confirm(dpid, xid, "failed")  # Nobody knows whether the switch has installed it

    # ==========================================
    # 3. INCOMING PACKET HANDLER (LEARNING AND RULE WRITING)
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        if self.datapaths.get(datapath.id) is not datapath:
            return  # Read late, from a connection that has ended. What we learn from it must not count for the present one
        in_port = msg.match['in_port']  # Find which port the packet entered the switch from.
        self._count_packet_in()
        if in_port in self.router_cards.get(datapath.id, ()):
            self.router_counts.setdefault((datapath.id, in_port), [0, 0])[1] += 1
        if self._is_shed(datapath.id, in_port, msg.data):
            return
        if (datapath.id, in_port) not in self.limited_ports and not self.monitor_only:
            self._limit_port(datapath, in_port)

        eth, kind, header = read_headers(msg.data)  # Open the packet.
        if eth is None:
            return  # Shorter than an Ethernet header
        out_port = self._inspect(datapath, in_port, eth, kind, header)
        if self.monitor_only:
            if self._forwards_by_itself(datapath.id) and getattr(msg, "cookie", WATCH_COOKIE) == WATCH_COOKIE:
                return  # This is only a copy. The switch has forwarded the packet, or the rule would be another one.
            if out_port is None:  # Whatever we think of this packet, it must arrive
                out_port = self.mac_to_port.get(datapath.id, {}).get(eth.dst, ofproto.OFPP_FLOOD)
        if out_port is None or out_port == in_port:
            return  # Refused, or the receiver is behind the same port and has the packet already

        # Physically forward this first packet to its target port.
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        parser = datapath.ofproto_parser
        datapath.send_msg(parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port,
                                              actions=[parser.OFPActionOutput(out_port)], data=data))

    # Returns True for a packet that is ignored because the controller cannot keep up. Everything that waits for it, also the
    # counters of the switches, would be late otherwise. In the lab, one flood of new conversations left hosts without an
    # answer to their ARP requests for up to 20 seconds. ARP has its own limits and is never ignored here.
    def _is_shed(self, dpid, port, data):
        if self.events.qsize() < self.events.maxsize / 2 or data[12:14] == b"\x08\x06" or self.monitor_only and not self._forwards_by_itself(dpid):
            return False
        now = time.monotonic()
        started, count, seconds = self.while_busy.get((dpid, port), (now, 0, 0))
        if now - started > 1:  # seconds: how many in a row had too many packets
            started, count, seconds = now, 0, seconds + 1 if count > MAX_PACKETS_WHILE_BUSY and now - started <= 2 else 0
        self.while_busy[(dpid, port)] = (started, count + 1, seconds)
        if count == MAX_PACKETS_WHILE_BUSY and seconds >= BUSY_SECONDS - 1 and self.policy.port(dpid, port).kind != "switch":
            self._report(self._event("overload", (dpid, port), {dpid: "monitor" if self.monitor_only else "limited"},
                         target_scope="ingress_port", ingress_port=port, reason=
                         f"The controller cannot keep up with the new conversations from switch {dpid}, port {port}"))
        return count >= MAX_PACKETS_WHILE_BUSY

    # Learns from a packet and installs the rule for its conversation. Returns the port to send it to, or None
    # if it must not be passed on.
    def _inspect(self, datapath, in_port, eth, kind, header):
        ofproto = datapath.ofproto
        dst = eth.dst  # Destination MAC address
        src = eth.src  # Source MAC address
        dpid = datapath.id  # Switch ID
        place = self.policy.port(dpid, in_port)
        if kind == IPV6 and self.ipv6 == "drop":
            return None  # Sent before the switch got the rule that drops IPv6
        if is_group_address(src):
            return None  # Not allowed. Learning it would send all broadcasts to this port only.
        self._forget_old_notes()
        if place.is_entry:
            # Whoever invents network cards must not fill our memory, so the limit for new ones comes first
            if place.kind != "host" and not place.macs and ((dpid, in_port), src) not in self.claims \
                    and self._is_one_new_host_too_many(dpid, in_port, src):
                return None
            if self._is_foreign_card(datapath, in_port, place, src):
                return None

        # If destination MAC port is known, use it; otherwise, send everywhere (FLOOD).
        out_port = self.mac_to_port.get(dpid, {}).get(dst, ofproto.OFPP_FLOOD)
        # If destination is found (not FLOOD), an IPv4 (Internet) packet gets a rule on the switch.
        # A multicast stream gets one as well, which sends it everywhere. In monitor mode the switch finds the way.
        is_multicast = is_group_address(dst) and dst != switch_rules.EVERYONE
        needs_rule = kind == IPV4 and header is not None and (out_port != ofproto.OFPP_FLOOD or is_multicast or self._forwards_by_itself(dpid))
        if kind == IPV4 and header is not None:
            flow = (src, dst, header.src, header.dst, header.proto)
        else:
            flow = (src, dst, getattr(header, "src_ip", None), getattr(header, "dst_ip", None), None)  # ARP or unknown

        enters_here = self._enters_here(dpid, in_port, flow, needs_rule)
        if enters_here and not place.is_entry and self._is_one_new_host_too_many(dpid, in_port, src):
            return None

        # ARP tells the address of the sender as well, and a forger can lie in both
        ipv4_pkt = header if kind == IPV4 else None
        if header is not None and place.kind != "router":  # Behind a router there are many addresses
            address = header.src if kind == IPV4 else header.src_ip
            if self._uses_forged_addresses(datapath, in_port, src, address, enters_here):
                return None

        is_home = self._learn_port(datapath, in_port, src)
        if place.kind == "router":
            cards = self.router_cards.get(dpid, {}).get(in_port, ())
            if src not in cards and len(cards) <= MAX_ROUTER_CARDS:
                self._count_udp(datapath, in_port, src)
        now = time.monotonic()
        waiting = self._waiting_packets((dpid, *flow)) if needs_rule else 0
        if waiting > MAX_WAITING_PACKETS:
            return None
        answers = needs_rule and self._answers(flow)
        if enters_here and waiting == 0 and not answers and self._keeps_the_controller_busy(
                datapath, in_port, CONVERSATIONS if needs_rule else ARP_PACKETS if kind == ARP and out_port != ofproto.OFPP_FLOOD else BROADCASTS):
            if needs_rule:  # Otherwise its next packet would look like one that was waiting for the rule
                del self.installed[(dpid, *flow)]
            return None
        if needs_rule and not enters_here and waiting == 0 and not answers and self._forwards_by_itself(dpid):
            self._limit_copies(datapath, in_port, now)

        # A known host on another port may be a forger, who wants to look like the one who was attacked
        if ipv4_pkt is not None and (is_home or now - self.moved.get((dpid, src), (-SOURCE_WINDOW_SECONDS,))[0] >= SOURCE_WINDOW_SECONDS):
            self._note_opener(flow)

        if out_port == in_port:
            return out_port
        if needs_rule:
            self.arrivals[(dpid, *flow)] = (time.monotonic(), in_port)
            if enters_here and waiting == 0 and out_port != ofproto.OFPP_FLOOD and not self.monitor_only:
                self._prepare_way(datapath, flow)
            self._install(datapath, in_port, flow, out_port)
        if enters_here and flow in self.entries:
            self.entries[flow][2][dpid] += 1
        if needs_rule and place.kind == "router" and header.proto == slow_floods.UDP and not self.policy.service(header.src, header.dst, header.proto):
            self.router_counts.setdefault((dpid, in_port), [0, 0])[0] += 1
        return out_port

    # Learning Phase: Record the port for this MAC address in the dictionary. Returns True if it was seen there first.
    def _learn_port(self, datapath, in_port, src):
        dpid = datapath.id
        hosts = self.mac_to_port.setdefault(dpid, {})
        previous = hosts.pop(src, in_port)  # Put the host at the end, so that the first one is the quietest
        hosts[src] = in_port
        homes = self.home_ports.setdefault(dpid, {})
        homes[src] = homes.pop(src, in_port)
        is_home = homes[src] == in_port
        for known in (hosts, homes):
            if len(known) > MAX_KNOWN_HOSTS:
                del known[next(iter(known))]
        if previous != in_port:
            if is_home:  # Somebody else has used its address meanwhile
                self._forget_rules_to(datapath, src, previous)
            else:
                self.moved[(dpid, src)] = (time.monotonic(), in_port)
        return is_home

    # Installs the rule on the other switches of the way as well. Otherwise each of them would have to ask in turn, and a
    # stream that starts at full speed would lose its first second. A switch is on the way if it knows both hosts
    # behind different ports. If this is wrong, the switch asks as usual.
    def _prepare_way(self, datapath, flow):
        src, dst = flow[:2]
        for other in list(self.datapaths.values()):
            ports = self.mac_to_port.get(other.id, {})
            if other is not datapath and src in ports and dst in ports and ports[src] != ports[dst] and flow not in self.active.get(other.id, ()):
                self._install(other, ports[src], flow, ports[dst])

    # Installs the forwarding rule. The switch will handle future packets itself and start COUNTING THEM IN THE BACKGROUND!
    def _install(self, datapath, in_port, flow, out_port):
        src, dst, src_ip, dst_ip, protocol = flow
        dpid = datapath.id
        # Match rule: Only packets from this Source IP to this Destination IP! The MAC addresses tell which hosts are
        # really talking, also if one of them forges an IP address. The port tells apart who uses the same addresses.
        match = {"in_port": in_port, "eth_type": IPV4, "eth_src": src, "eth_dst": dst}
        priority, options = WIDE_PRIORITY, {"hard_timeout": BLOCK_SECONDS}
        if self._has_room(dpid, in_port, flow):
            match |= {"ipv4_src": src_ip, "ipv4_dst": dst_ip, "ip_proto": protocol}
            priority, options = FORWARD_PRIORITY, {}
        elif self._forwards_by_itself(dpid):
            return  # The switch forwards it anyway. It is only not measured.
        elif is_group_address(dst):  # A sender can invent any number of them, so they share one rule
            if not dst.startswith("01:00:5e"):
                return
            match["eth_dst"] = switch_rules.ALL_MULTICAST
        action = switch_rules.output(datapath, datapath.ofproto.OFPP_NORMAL if self._forwards_by_itself(dpid) else out_port)
        datapath.send_msg(switch_rules.add(datapath, FORWARD, priority, match, [action], WATCH_COOKIE if self.monitor_only else FORWARD_COOKIE,
                                           idle_timeout=IDLE_SECONDS, **options))

    # Returns False if a switch has too many rules, or one port uses more than half of them. Then all conversations
    # between two network cards share one rule: nobody loses the connection, but they are only measured together.
    def _has_room(self, dpid, port, flow):
        if flow in self.active.get(dpid, ()):
            return True  # It replaces its old rule
        counts = self.rule_counts.setdefault(dpid, Counter())
        total, limit = counts.total(), self.policy.max_rules
        if total >= limit or counts[port] >= limit // 2:
            event = self._event("overload", (dpid, "rules"), target_scope="switch_capacity", ingress_port=port, reason=
                                f"Switch {dpid} has {total} rules, {counts[port]} for port {port}: conversations now share rules")
            if not event.states:
                event.states[dpid] = "none"  # Nothing is dropped
                self._report(event)
            return False
        self.young_rules.setdefault(dpid, {})[flow] = (time.monotonic(), port)  # First, see _count_rules
        counts[port] += 1
        self.active.setdefault(dpid, set()).add(flow)
        return True

    def _count_packet_in(self):
        since, count = self.packet_ins[-1]
        now = time.monotonic()
        if now - since > 5 or len(self.packet_ins) == 1:
            self.packet_ins.append((now, count + 1))
        else:
            self.packet_ins[-1] = (since, count + 1)

    # ---- network cards at the ports of the policy ----
    # Returns True if a network card does not belong to this port. Whoever uses the address of another host could take
    # over its traffic or have it blocked. At the port of a single host, the switch then refuses all other cards.
    def _is_foreign_card(self, datapath, port, place, mac):
        now = time.monotonic()
        here = (datapath.id, port)
        cards = self.cards.setdefault(here, {})
        why = self._why_foreign(here, place, mac, cards, now)
        if why == "moving":
            return not self.monitor_only  # It is not clear yet. The sender tries again.
        if why:
            is_complete = bool(place.macs) or place.kind == "host" and len(cards) >= place.cards
            if not is_complete and sum(block.dpid == here[0] and block.name[:2] == ("card", port) for block in list(self.rules.values())) >= MAX_CARD_BLOCKS:
                return not self.monitor_only
            event = self._event("forged", (*here, "card", None if is_complete else mac), src_mac=mac,
                                card_policy=True, reason=f"Network card {mac} on switch {here[0]}, port {port} {why}")
            if event.states.get(here[0]) in (None, "failed", "missing", "expired"):
                say(f"[🛡️ DEFENSE] {event.reason}: {'only reported' if self.monitor_only else 'REFUSED'}!")
                self._refuse_card(datapath, event, port, place, mac, cards, is_complete)
                self._report(event)
            return not self.monitor_only
        home = self.homes.get(mac)
        if home != here:
            if home:
                if mac in cards:  # Its owner is back, so nobody else may go on with its address
                    self.cards.get(home, {}).pop(mac, None)
                self._forget_host(mac)
                for homes in self.home_ports.values():
                    homes.pop(mac, None)
            self.homes[mac] = here
        if place.kind == "host" and not place.macs and mac not in cards:  # Whoever it has replaced can be somewhere else now
            for old in [card for card, (_, heard) in list(cards.items()) if now - heard > NEXT_CARD_SECONDS][:max(0, len(cards) + 1 - place.cards)]:
                cards.pop(old, None)
                if self.homes.get(old) == here:
                    self.homes.pop(old, None)
                    self._forget_host(old)
        cards[mac] = (cards.get(mac, (now,))[0], now)
        self.claims.pop((here, mac), None)
        return False

    def _why_foreign(self, here, place, mac, cards, now):
        if place.macs and mac not in place.macs:
            return "is not allowed there by the policy"
        # A device that was replaced without unplugging the cable is forgotten after some time
        if place.kind == "host" and mac not in cards:
            others = [card for card, (_, heard) in list(cards.items()) if now - heard <= NEXT_CARD_SECONDS]
            if len(others) >= place.cards:
                return f"is not the one of this port ({others[0]})"
        home = self.homes.get(mac)
        if home and home != here:
            its_port = self.policy.port(*home)
            since, heard = self.cards.get(home, {}).get(mac, (now, 0))
            if mac in its_port.macs:
                return f"belongs to switch {home[0]}, port {home[1]}"
            # It was here first, and the other port has not had it for long. Nobody can know which one is the copy. A phone
            # that says nothing for a moment is more frequent than an attacker at the place that it has just left.
            if mac in cards and cards[mac][0] < since and now - since <= BLOCK_SECONDS:
                return None
            if its_port.kind == "host":
                return f"belongs to switch {home[0]}, port {home[1]}" if now - heard <= CARD_SECONDS else None
            # A phone changes from one access point to another in a moment. If the old port goes on sending, it is a copy.
            claimed = self.claims.setdefault((here, mac), now)
            if heard > claimed + 0.5:
                return f"belongs to switch {home[0]}, port {home[1]}, and is still in use there"
            is_measured = self.measured.get(home[0], (None, 0))[1] > claimed + 0.5 or home[0] not in self.datapaths
            if now - claimed < MOVE_SECONDS or not is_measured:
                return "moving"
        return None

    # is_complete: all cards of the port are known. Otherwise one that has not said anything yet would be locked out.
    def _refuse_card(self, datapath, event, port, place, mac, cards, is_complete):
        match = {"in_port": port}
        if is_complete:
            for card in (place.macs or list(cards)) if not self.monitor_only else ():
                # Longer than any block, because it only is an exception from it
                datapath.send_msg(switch_rules.add(
                    datapath, SECURITY, OWN_CARD_PRIORITY, {"in_port": port, "eth_src": card}, [switch_rules.go_to(datapath, LIMITS)],
                    KNOWN_COOKIE, hard_timeout=switch_rules.EXCEPTION_SECONDS))
        else:
            match["eth_src"] = mac
        self._block(datapath, event, match, CARD_PRIORITY, name=("card", port, match.get("eth_src")))

    # The conversation goes on, although no packet reaches the controller
    # may_learn: the first answer since the start. Later, a card without a home was unplugged while this answer waited.
    def _hear(self, dpid, port, mac, when, may_learn):
        here = (dpid, port)
        if may_learn and mac not in self.homes and self.policy.port(dpid, port).is_entry:
            # The rule is older than this controller. Its host was accepted at this port, or the rule would not exist.
            self.cards.setdefault(here, {}).setdefault(mac, (when, when))
            self.homes.setdefault(mac, here)
        cards = self.cards.get(here, {})
        if mac in cards:
            cards[mac] = (cards[mac][0], max(cards[mac][1], when))

    # Returns False if another switch has passed this packet on. Then it has been checked and counted there.
    def _enters_here(self, dpid, port, flow, needs_rule):
        place = self.policy.port(dpid, port)
        if place.kind != "unknown":
            return place.is_entry
        now = time.monotonic()
        entry = self.entries.get(flow)
        if entry is None or now - entry[0] > ENTRY_SECONDS:
            # A switch that has lost its rules reports conversations that others still have a rule for
            if needs_rule and any(flow in self.active.get(other, ()) for other in list(self.datapaths) if other != dpid):
                return False
            self.entries[flow] = [now, (dpid, port), defaultdict(int), defaultdict(int)]
            return True
        _, first, passed_on, seen = entry
        if first == (dpid, port):
            entry[0] = now
            return True
        # More packets than we have passed on elsewhere come from somebody who repeats them. Only if there is a
        # rule, the other switches pass on more than we know of.
        elsewhere = sum(count for switch, count in passed_on.items() if switch != dpid)
        seen[dpid] += 1
        return seen[dpid] > elsewhere and not (needs_rule and elsewhere)

    # Returns True if a port shows more new hosts than can be real. They are ignored, not learned.
    def _is_one_new_host_too_many(self, dpid, port, mac):
        # Its port may have been forgotten because of a forger, but its address has not
        if mac in self.mac_to_port.get(dpid, {}) or mac in self.known_addresses.get(dpid, {}):
            return False
        now = time.monotonic()
        started, count = self.new_hosts.get((dpid, port), (now, 0))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, count = now, 0
        self.new_hosts[(dpid, port)] = (started, count + 1)
        if count == MAX_NEW_HOSTS_PER_PORT:
            say(f"[🛡️ DEFENSE] Too many new MAC addresses on switch {dpid}, port {port}: IGNORING new ones!")
            self._report(self._event("new_hosts", (dpid, port), {dpid: "monitor" if self.monitor_only else "limited"}, reason=
                         f"More than {MAX_NEW_HOSTS_PER_PORT} new MAC addresses on switch {dpid}, port {port}"))
        return count >= MAX_NEW_HOSTS_PER_PORT and not self.monitor_only

    # Returns True for packets that are too many for the controller. Neither a block rule nor a limit for each
    # network card would help: the sender can use the address of another host, or many addresses.
    def _keeps_the_controller_busy(self, datapath, port, what):
        now, dpid = time.monotonic(), datapath.id
        limit = self.policy.port(dpid, port).new_conversations if what == CONVERSATIONS else MAX_PACKETS_WITHOUT_RULE
        sender = (dpid, port, what)
        started, count = self.without_rule.get(sender, (now, 0))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, count = now, 0
        self.without_rule[sender] = (started, count + 1)
        if count == limit:
            reason = f"More than {limit} {what} from switch {dpid}, port {port}"
            say(f"[🛡️ DEFENSE] {reason}: {'only reported' if self.monitor_only else 'the rest is ignored'}")
            self._report(self._event("overload", (dpid, port), {dpid: "monitor" if self.monitor_only else "limited"},
                                     target_scope="ingress_port", ingress_port=port, reason=reason))
            if self._forwards_by_itself(dpid):
                self._stop_copies(datapath, port)
        is_ignored = count >= limit and not self.monitor_only
        if is_ignored and what == CONVERSATIONS:
            self.ignored[(dpid, port)] = (now,)
        return is_ignored

    # No more copies for a moment. The packets themselves are not touched.
    @staticmethod
    def _stop_copies(datapath, port):
        datapath.send_msg(switch_rules.add(datapath, FORWARD, LIMIT_PRIORITY, {"in_port": port}, [switch_rules.output(
            datapath, datapath.ofproto.OFPP_NORMAL)], WATCH_COOKIE, hard_timeout=SOURCE_WINDOW_SECONDS))

    # Only in monitor mode: a flood from random addresses is a new conversation for every switch on its way, and each of them would leave a
    # rule behind. The port where it enters stops its copies, and this does the same for the links. A link carries the conversations of
    # many hosts, so it may have as many as a router.
    def _limit_copies(self, datapath, port, now):
        name = (datapath.id, port, "copies")
        started, count = self.without_rule.get(name, (now, 0))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, count = now, 0
        self.without_rule[name] = (started, count + 1)
        if count == DEFAULTS["router"].new_conversations:
            self._stop_copies(datapath, port)

    # Removes everything that is no longer needed, at most once per SOURCE_WINDOW_SECONDS. Doing it
    # for every packet would slow the controller down exactly when it is flooded.
    def _forget_old_notes(self):
        now = time.monotonic()
        if now < self.next_cleanup:
            return
        self.next_cleanup = now + SOURCE_WINDOW_SECONDS
        for dpid in [dpid for dpid, since in list(self.connected.items())
                     if dpid not in self.datapaths and now - since > FORGET_SWITCH_SECONDS]:
            for notes in (self.connected, self.measured, self.flow_stats, self.port_flags, self.other_packets, self.udp, self.router_cards, self.router_packets, self.mac_to_port, self.home_ports, self.known_addresses,
                          self.active, self.rule_counts, self.young_rules, self.loads):
                notes.pop(dpid, None)
            self.uncounted.discard(dpid)
            self.prepared.discard(dpid)
        for notes, seconds, when in self.expiring:
            for key in [key for key, note in list(notes.items()) if now - note[when] > seconds]:
                notes.pop(key, None)
        for key in [key for key, (since, _) in self.arrivals.items()
                    if now - since > IDLE_SECONDS and key[1:] not in self.active.get(key[0], ())]:
            del self.arrivals[key]
        # Cards that have not been heard for a long time. Their owner may still come back until then.
        for here, cards in list(self.cards.items()):
            place = self.policy.port(*here)
            for mac in [mac for mac, (_, heard) in list(cards.items()) if now - heard > 2 * CARD_SECONDS]:
                if place.kind == "host" and len(cards) <= place.cards:
                    break  # The cable is still plugged in, so this is still its port
                cards.pop(mac, None)
                if self.homes.get(mac) == here:
                    self.homes.pop(mac, None)
        for key in [key for key, note in list(self.exact_flags.items()) if now - note[2] > 3 * STATS_TIMEOUT_SECONDS]:
            self.exact_flags.pop(key, None)
        for notes in (self.blocked_hosts, self.caught):
            for key in [key for key, until in list(notes.items()) if now >= until]:
                notes.pop(key, None)
        for key in [key for key, since in list(self.claims.items()) if now - since > SOURCE_WINDOW_SECONDS]:
            self.claims.pop(key, None)
        for key, block in list(self.rules.items()):  # Blocks of a switch that has gone. Those of the others are ended by _check_blocks.
            if key[0] not in self.datapaths and now - block.sent > block.seconds:
                self._end_block(block, "expired")
        for key in [key for key, sent in list(self.blocks.items()) if now - sent > BLOCK_SECONDS]:
            self.blocks.pop(key, None)

    # Returns how many packets of this flow have arrived since its rule was sent. A few are normal, a flood
    # leaves thousands behind before the rule takes effect.
    def _waiting_packets(self, flow):
        now = time.monotonic()
        installed, handled = self.installed.get(flow, (0, 0))
        if now - installed > WAITING_SECONDS:
            installed, handled = now, 0
        self.installed[flow] = (installed, handled + 1)
        if handled == MAX_WAITING_PACKETS:
            # The switch does not count this flow yet, but already counts its echoes
            self._remember(self.arriving_floods, flow[1:], now)
        return handled + (handled >= MAX_WAITING_PACKETS)

    # Notes a flow as the cause of the traffic between its two IP addresses.
    @staticmethod
    def _remember(causes, flow, now, rate=None):
        for pair in [pair for pair, (last, _, _) in list(causes.items()) if now - last >= BLOCK_SECONDS]:
            causes.pop(pair, None)
        causes[frozenset(flow[2:4])] = (now, flow, rate)

    # Notes which side started a conversation. The answers of an attacked server look like an attack
    # as well. Who spoke first tells the dashboard which of the two is the attacker.
    def _note_opener(self, flow):
        now, pair = time.monotonic(), (frozenset(flow[2:4]), flow[4])
        with self.openers_lock:
            note = self.openers.pop(pair, [flow[0], now])
            if now - note[1] > IDLE_SECONDS:
                note[0] = flow[0]  # The rules are gone, so this is a new conversation
            note[1] = now  # _measure does the same while packets do not reach us because of a rule
            self.openers[pair] = note
            if len(self.openers) > MAX_KNOWN_HOSTS:
                del self.openers[next(iter(self.openers))]

    # Returns True if the other side has started this conversation.
    def _answers(self, flow):
        with self.openers_lock:
            return self.openers.get((frozenset(flow[2:4]), flow[4]), (None,))[0] == flow[1]

    # Returns True if the packet comes from a host that forges addresses, and stops that host.
    # Whoever sees a packet with a forged MAC address suspects its owner. So the block must not hurt
    # the owner: it is limited to the port of the forger, and it stops only new addresses. The ones
    # that this MAC address has used already keep working. That matters between switches, where the
    # forger and the owner share a port.
    def _uses_forged_addresses(self, datapath, port, mac, ip, enters_here):
        if ip == "0.0.0.0":
            return False  # A host that does not have an address yet
        now = time.monotonic()
        known = self._addresses_of(datapath.id, mac)
        host = (datapath.id, port, mac)
        # Packets that were already waiting when the block was installed are dropped here, so that
        # the controller is quickly ready for others again.
        if now < self.blocked_hosts.get(host, 0):
            return ip not in known
        if ip in known and now - known[ip][0] > SOURCE_WINDOW_SECONDS:
            known[ip][1] = now
            return False
        if not enters_here:
            self._know(known, ip, now)
            return False

        started, addresses = self.sources.get(host, (now, set()))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, addresses = now, set()
        addresses.add(ip)
        self.sources[host] = (started, addresses)
        # Whoever has just been blocked for a flood must not go on with a new address
        evades = ip not in known and now < self.caught.get(host, 0)
        if len(addresses) <= MAX_SOURCES_PER_HOST and not evades:
            self._know(known, ip, now)
            return False

        del self.sources[host]
        reason = (f"{'New IP address after a flood' if evades else f'More than {MAX_SOURCES_PER_HOST} IP addresses'}"
                  f" from one network card on switch {datapath.id}, port {port}")
        event = self._event("forged", (datapath.id, port, mac), src_mac=mac, reason=reason)
        if not self.monitor_only:
            self.blocked_hosts[host] = now + BLOCK_SECONDS
            self._forget_host(mac)
            self._block_forged(datapath, event, port, mac, known)
        else:
            event.states[datapath.id] = "monitor"
        say(f"[🛡️ DEFENSE] Host {mac} on switch {datapath.id}, port {port} uses forged IP addresses: "
            f"{'only reported' if self.monitor_only else f'new addresses are BLOCKED for {BLOCK_SECONDS} seconds'}!")
        self._report(event)
        return not self.monitor_only

    # Remembers an address of a host: since when it is in use, and when it was used last. If there are too
    # many, one that is not used any more makes room. The first one always stays: it is most likely
    # the real one, and a forger could push it out while its owner is quiet.
    @staticmethod
    def _know(known, ip, now):
        if ip in known:
            known[ip][1] = now
            return
        if len(known) >= MAX_SOURCES_PER_HOST:
            oldest = min(list(known)[1:], key=lambda address: known[address][1])
            if now - known[oldest][1] <= IDLE_SECONDS:
                return
            del known[oldest]
        known[ip] = [now, now]

    # The IP addresses of a host, oldest first. The host is put at the end, so that the quietest is first.
    def _addresses_of(self, dpid, mac):
        hosts = self.known_addresses.setdefault(dpid, {})
        hosts[mac] = hosts.pop(mac, {})
        if len(hosts) > MAX_KNOWN_HOSTS:
            del hosts[next(iter(hosts))]
        return hosts[mac]

    # The forger has also taught us a wrong port for this MAC address. Everything learned about it is
    # deleted on every switch, until its owner sends the next packet.
    # is_unplugged: its rules at the old port stay until they are idle. Nobody else can use them, and without their counters
    # somebody could hide a flood by interrupting the link all the time.
    def _forget_host(self, mac, is_unplugged=False):
        for flow in [flow for flow in self.installed if mac in flow[1:3]]:
            del self.installed[flow]
        for datapath in list(self.datapaths.values()):
            if self._forwards_by_itself(datapath.id):
                continue  # The switch finds the way without us
            self.mac_to_port.get(datapath.id, {}).pop(mac, None)
            if not is_unplugged:
                self._delete_rules(datapath, eth_src=mac)
            self._delete_rules(datapath, eth_dst=mac)

    # A forger has used the address of this host, and rules from this time still send to the wrong port.
    # They would do so for as long as somebody uses them. All other rules stay.
    def _forget_rules_to(self, datapath, mac, port):
        if self._forwards_by_itself(datapath.id):
            return
        for flow in [flow for flow in self.installed if flow[0] == datapath.id and flow[2] == mac]:
            del self.installed[flow]
        self._delete_rules(datapath, port, eth_dst=mac)

    # Deletes the forwarding rules with these addresses, or only those that send to this port.
    def _delete_rules(self, datapath, port=ofproto_v1_3.OFPP_ANY, **match):
        switch_rules.delete(datapath, WATCH_COOKIE if self.monitor_only else FORWARD_COOKIE, port=port, eth_type=IPV4, **match)

    def _block_forged(self, datapath, event, port, mac, known):
        meter = switch_rules.meter_number(switch_rules.PORT_METER, port)
        for ip in known:
            # The second rule replaces the first one. Without support for meters the first one stays.
            for instructions in (self._to_controller(datapath), self._to_controller(datapath, meter)):
                datapath.send_msg(switch_rules.add(
                    datapath, FORWARD, KNOWN_PRIORITY, {"in_port": port, "eth_type": IPV4, "eth_src": mac, "ipv4_src": ip}, instructions,
                    KNOWN_COOKIE, hard_timeout=switch_rules.EXCEPTION_SECONDS))
        self._block(datapath, event, {"in_port": port, "eth_type": IPV4, "eth_src": mac}, FORGED_PRIORITY, name=("forged", port, mac))

    # ==========================================
    # 4. STATISTICS REQUEST (RADAR) LOOP
    # ==========================================
    def _monitor(self):
        self._request_all_stats()
        hub.sleep(1)  # Sleep for 1 second and ask again (Provides 1-second interval data flow).

    def _request_all_stats(self):
        # For each active switch in the network...
        # (a copy, because switches connect and disconnect in another thread meanwhile)
        for dp in list(self.datapaths.values()):
            # Nothing new is requested while the last answer is still being evaluated, so the
            # queue cannot grow. A busy system measures less often instead of falling behind.
            with self.stats_lock:
                if self.datapaths.get(dp.id) is not dp:
                    continue
                is_due = time.monotonic() - self.stats_requested.get(dp.id, -EVALUATING) > STATS_TIMEOUT_SECONDS
                if is_due:
                    self.stats_requested[dp.id] = time.monotonic()
                else:
                    self.poll_trace.expire(dp.id)
            if is_due:
                self._request_stats(dp)  # Request counter data.

    def _finish_poll_trace(self):
        with self.stats_lock:
            self.poll_trace.finish()

    def _stats_xid(self, datapath, request, trace):
        with self.xid_lock:
            datapath.set_xid(request)
            if trace:
                trace.reserve(request)

    def _send_stats(self, datapath, request, trace, meta):
        # A send may yield to a reply, a disconnect or shutdown. The request
        # is already registered and only that exact request can fail here.
        sent = False
        try:
            sent = datapath.send_msg(request)
        finally:
            if sent is False and meta:
                with self.stats_lock:
                    trace.send_error(meta)

    # Function requesting Flow statistics from the switch.
    def _request_stats(self, datapath):
        check_here = self.check_ingress and (datapath.id in self.host_switches or self.policy.other_ports.kind == "host")
        # Half an answer is useless: the missing flows would look finished. A late answer that has
        # not started yet is still welcome, otherwise a slow switch would never be measured.
        request = datapath.ofproto_parser.OFPFlowStatsRequest(datapath)
        with self.stats_lock:
            if self.datapaths.get(datapath.id) is not datapath:
                return
            trace = self.poll_trace.begin(datapath, self.telemetry)
            self._stats_xid(datapath, request, trace)
            late = [xid for xid, parts in self.answers.get(datapath.id, {}).items() if not parts][-2:]
            self.answers[datapath.id] = {xid: [] for xid in (*late, request.xid)}
            asked = self.asked.get(datapath.id, {}) | {request.xid: time.monotonic()}
            self.asked[datapath.id] = {xid: asked.get(xid, 0) for xid in self.answers[datapath.id]}
            if check_here:
                self.poll_timing.begin(datapath, request.xid, asked[request.xid])
            flow = trace.request(request, "flow") if trace else None
        self._send_stats(datapath, request, trace, flow)
        if any(block.meter and block.dpid == datapath.id for block in list(self.rules.values())):
            datapath.send_msg(datapath.ofproto_parser.OFPMeterStatsRequest(datapath, 0, datapath.ofproto.OFPM_ALL))
        if check_here or self.telemetry and self.telemetry.asks_for_more:
            ports = datapath.ofproto_parser.OFPPortStatsRequest(datapath, 0, datapath.ofproto.OFPP_ANY)
            port = None
            if check_here or trace:
                with self.stats_lock:
                    if self.datapaths.get(datapath.id) is not datapath:
                        return
                    self._stats_xid(datapath, ports, trace)
                    if check_here:
                        self.port_polls[datapath.id] = ports.xid, asked[request.xid]
                        self.poll_timing.sent(datapath, request.xid, ports.xid, time.monotonic())
                    if trace:
                        port = trace.request(ports, "port", flow["poll_id"])
            self._send_stats(datapath, ports, trace, port)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev):
        msg, now = ev.msg, time.monotonic()
        dpid = msg.datapath.id
        if self.datapaths.get(dpid) is not msg.datapath:
            return
        if getattr(self.telemetry, "records_polls", False):
            received_ns = time.monotonic_ns()
            with self.stats_lock:
                self.poll_trace.reply(msg, "port", received_ns)
        elif self.telemetry:
            self.telemetry.ports(msg.datapath, msg.buf, now)
        if self.check_ingress:
            with self.stats_lock:
                poll = self.port_polls.get(dpid)
                if not poll or self.datapaths.get(dpid) is not msg.datapath or poll[0] != msg.xid:
                    return
                del self.port_polls[dpid]
                # Incomplete or split answers cannot corroborate a decision.
                if (not getattr(msg, "body", None) or msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE
                        or now - poll[1] > COUNTER_MARGIN * self.intervals.get(dpid, 1)):
                    self.poll_timing.reply(msg.datapath, msg.xid, now, False)
                    self.port_samples.pop(dpid, None)
                    return
                counts = {p.port_no: p.rx_packets for p in msg.body}
                if len(counts) != len(msg.body):
                    self.poll_timing.reply(msg.datapath, msg.xid, now, False)
                    self.port_samples.pop(dpid, None)
                    return
                self.port_samples[dpid] = self.port_samples.get(dpid, ())[-3:] + ((now, counts),)
                self.poll_timing.reply(msg.datapath, msg.xid, now, True, self.port_samples[dpid], time.monotonic())

    def _decision_snapshot(self, datapath, received, *, stale=False):
        # The cutoff is when the first eligible cross-check reads the data
        # or rejects it because the time budget has already elapsed.
        locked = self.stats_lock.acquire(blocking=False)
        try:
            if self.datapaths.get(datapath.id) is not datapath:
                return ()
            r = self.poll_timing.active.get(datapath.id)
            if not r or r.switch is not datapath or r.flow != received:
                return ()
            samples = r.samples
            if locked:
                self.poll_timing.decision(datapath, received, time.monotonic(), stale=stale)
            return () if stale else samples
        finally:
            if locked:
                self.stats_lock.release()

    # ==========================================
    # 6. AI COMMUNICATION AND FEATURE EXTRACTION
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        msg = ev.msg
        trace = getattr(self.telemetry, "records_polls", False)
        if trace:
            received_ns = time.monotonic_ns()
        with self.stats_lock:
            if self.datapaths.get(msg.datapath.id) is not msg.datapath:
                return  # Left over from a connection that has ended
            received = time.monotonic()  # Exclude any time spent copying the raw part.
            if trace:
                self.poll_trace.reply(msg, "flow", received_ns)
            parts = self.answers.get(msg.datapath.id, {}).get(msg.xid)
            if parts is None:
                return  # The rest of an answer that was given up
            parts.append((msg.body, msg.buf if self.telemetry and not trace else None))
            # A switch with many rules splits its answer into several messages
            if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
                self.stats_requested[msg.datapath.id] = received  # The next part has its own time limit
                return
            del self.answers[msg.datapath.id]
            requested = self.asked.get(msg.datapath.id, {}).get(msg.xid, 0)
            self.stats_requested[msg.datapath.id] = EVALUATING
            self.poll_timing.flow(msg.datapath, msg.xid, received, self.port_samples.get(msg.datapath.id, ()))
        packets = {port: tuple(self.router_counts.get((msg.datapath.id, port), (0, 0))) for port in self.router_cards.get(msg.datapath.id, ())}
        self.stats_queue.put((msg.datapath, [stat for body, _ in parts for stat in body], requested, [message for _, message in parts], packets, received))

    def _evaluate_next(self):
        datapath, stats, requested, messages, packets, received = self.stats_queue.get()
        if self.datapaths.get(datapath.id) is not datapath:
            return  # The switch has reconnected since
        try:
            if self.telemetry and not getattr(self.telemetry, "records_polls", False):
                self.telemetry.counters(datapath, messages, requested, received)
            self._check_blocks(datapath, stats, requested, received)
            self.router_packets[datapath.id] = packets
            self._judge(datapath, self._measure(datapath, stats, received, requested), received)
        finally:
            with self.stats_lock:
                if self.datapaths.get(datapath.id) is datapath:
                    self.stats_requested.pop(datapath.id, None)

# os-ken 4 removed the "osken-manager" command, so the controller starts itself.
if __name__ == "__main__":
    sys.setswitchinterval(THREAD_SWITCH_SECONDS)
    app_manager.AppManager.run_apps(["sdn_controller", "os_ken.controller.ofp_handler"])
