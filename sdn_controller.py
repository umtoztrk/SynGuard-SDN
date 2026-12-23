# --- REQUIRED LIBRARIES ---
from os_ken.base import app_manager  # Imports OS-Ken's base application class.
from os_ken.controller import ofp_event  # Required to catch events coming from the switch.
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls  # Determines at which stages events are listened to.
from os_ken.ofproto import ofproto_v1_3  # Indicates we will use OpenFlow 1.3 protocol.
from os_ken.lib.packet import ethernet, arp, ipv4, vlan  # Used to open and read network packets (Ethernet, IP).
from os_ken.lib import hub  # Used to run infinite loops (threads) in the background.
import time  # Used to notice when a switch does not answer.
import requests  # Used to send data to the AI API (FastAPI).
from collections import defaultdict
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import os
import ssl
import struct
import threading
import uuid
from os_ken.controller.controller import CONF
from control_channel import MAX_NORMAL_PKTS_PER_S, SMALL_PACKET_BYTES, apply_limits, host_key

AI_URL = "http://127.0.0.1:8000"


# A closed terminal or a full disk must not end a thread of the controller.
def say(text):
    try:
        print(text)
    except (OSError, ValueError):
        pass


IPV4, ARP, IPV6 = 0x0800, 0x0806, 0x86DD
VLAN_TAGS = (0x8100, 0x88A8)


# Reads only the headers that are needed. The general parser of OS-Ken also opens TCP, and a single
# packet with a TCP option of length 0 keeps it in an endless loop, which stops the whole controller.
def read_headers(data):
    """Returns the Ethernet header, the type of the content behind VLAN tags, and the IPv4 or ARP header."""
    eth = kind = header = None
    try:
        eth, _, rest = ethernet.ethernet.parser(data)
        kind = eth.ethertype
        for _ in range(2):
            if kind in VLAN_TAGS:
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


def is_group_address(mac):
    """True for broadcast and multicast addresses. Only a receiver can have one."""
    return int(mac[:2], 16) & 1 == 1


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

# How long an attack stays blocked. Source addresses can be forged, so a permanent rule
# would let an attacker cut off an innocent host for good. If the attack is still running
# when the rule ends, it is detected and blocked again.
BLOCK_SECONDS = 60

# If an attacker forges the address of another host, the server answers that host, and the host
# rejects every answer. Both look like an attack, but they end by themselves when the flood itself
# is blocked. Such an echo is let through for this time, if the flood was at least half as fast and
# comes from another port. Only a few floods within BLOCK_SECONDS are accepted as an excuse. After that
# each one costs a short block, for innocent hosts as well.
ECHO_SECONDS = 2.5
ECHO_FACTOR = 2
MAX_ECHO_CAUSES = 5
ECHO_BLOCK_SECONDS = 5
# The switch counts a flood that has just started a moment later than its echoes. So for one measurement,
# the packets that wait for its rule are an excuse too, although nobody knows yet how fast it is.
ARRIVING_SECONDS = 1

# The counters show the packets from before a block for one more measurement
BLOCK_TAKES_EFFECT_SECONDS = 2

# Ask a switch again if its counters did not arrive, or stopped arriving, within this time.
STATS_TIMEOUT_SECONDS = 10
EVALUATING = float("inf")  # The counters have arrived, so there is nothing to wait for

# Rules of finished connections are removed after this time. Otherwise every forged address
# would leave one behind forever and slow down all later measurements.
IDLE_SECONDS = 30

# Packets that a switch sent us before a new rule took effect. A few are normal, a flood leaves
# tens of thousands. Only the first ones are forwarded, so that the rest does not hold up others.
MAX_WAITING_PACKETS = 20
WAITING_SECONDS = 10

# A host normally uses one address. If a network card (MAC address) sends from more than this
# many addresses within SOURCE_WINDOW_SECONDS, the addresses are forged. The AI cannot see such
# a flood, because every forged address is a new flow with a single packet.
# A router behind a switch port would also look like this: raise the limit if you add one.
# The first address of a host, and those it has used for longer than this time, keep working during a block.
MAX_SOURCES_PER_HOST = 10
SOURCE_WINDOW_SECONDS = 10

# New hosts accepted on one switch port within SOURCE_WINDOW_SECONDS. A flood with forged MAC
# addresses looks like thousands of new hosts. Known hosts behind the port are not affected.
MAX_NEW_HOSTS_PER_PORT = 50
# Hosts remembered per switch. The one that was quiet for the longest time is forgotten first.
MAX_KNOWN_HOSTS = 10000

# Packets for which no rule exists reach the controller: broadcasts, packets to unknown hosts, and the
# first one of every conversation. More than this from one port within SOURCE_WINDOW_SECONDS would keep
# the controller busy for everyone. The rest is ignored.
# Every switch sends such a packet to the controller again: with the seven switches of start.sh, seven times.
MAX_PACKETS_WITHOUT_RULE = 500
# A new conversation also leaves a rule behind. Reading the counters of 6000 rules takes the controller about half
# a second for each switch, so it would be busy with them long after the flood. Answers do not count, because
# a server may have many clients.
MAX_NEW_CONVERSATIONS = 300
# Ignoring them is not enough: they fill the connection between the switch and the controller, and the packets
# of all others wait behind them. So the switch itself drops what one port sends beyond this rate.
# It must allow more than MAX_PACKETS_WITHOUT_RULE, or such a flood would not be reported any more.
MAX_PACKETS_PER_SECOND_AND_PORT = 1000

# Only the port where a packet enters the network counts it. Between two switches, an attacker could use up the
# limits of the hosts behind the same port. A packet passes all switches within this time.
ENTRY_SECONDS = 2

# Everything known about a switch is forgotten when it has been away for this long
FORGET_SWITCH_SECONDS = 600

# The confirmations of a fast download are small packets as well, and as many as in a flood. But
# each of them answers at least one full packet of the other side. A flood gets small answers.
MIN_BYTES_PER_CONFIRMATION = 1000

# After the AI did not answer, decide without it for this long, instead of waiting for every switch
AI_PAUSE_SECONDS = 5

# Rules from weak to strong. Priority 0 sends everything unknown to the controller.
LIMIT_PRIORITY = 1      # The same for one port, but with a limited rate
IPV6_PRIORITY = 2       # Drops IPv6 on the switch
FORGED_PRIORITY = 5     # Drops the forged addresses of a host, but not its running conversations
KNOWN_PRIORITY = 6      # Exception from it for the addresses the host really uses
FORWARD_PRIORITY = 10   # One rule per conversation. These counters are measured.
BLOCK_PRIORITY = 100    # Drops one conversation that is a flood
FORWARD_COOKIE = 0x5D4  # Marks forwarding rules, so that they can be deleted without the block rules

FLOWS_PER_REQUEST = 500        # The AI rates this many flows in one call
CHARTED_FLOWS = 20             # Measurements per answer that are sent to the dashboard, the fastest first
HEARTBEAT_SECONDS = 2          # The dashboard hears from the controller at least this often
MAX_UNSENT_EVENTS = 1000       # Kept while the dashboard cannot be reached
EVENTS_PER_REPORT = 100
MAX_REPORTED_RATE = 10 ** 12   # The dashboard refuses larger numbers
NOT_COUNTED = 2 ** 64 - 1      # OpenFlow: the switch does not support this counter


def flow_id(dpid, key):
    src_mac, dst_mac, src_ip, dst_ip = key
    return f"{dpid}:{src_mac}-{dst_mac}:{src_ip}-{dst_ip}"


@dataclass
class Flow:
    """What one conversation did on one switch since the last measurement."""
    key: tuple  # (source MAC, destination MAC, source IP, destination IP)
    id: str
    rate: float  # packets per second
    size: float  # average bytes per packet
    result: str = "ALLOW"

    @property
    def opposite(self):
        src_mac, dst_mac, src_ip, dst_ip = self.key
        return dst_mac, src_mac, dst_ip, src_ip

    @property
    def rule(self):
        """What a block of this flow matches."""
        return self.key[0], *self.key[2:]

    # THE 4 MATHEMATICAL FEATURES REQUIRED BY AI
    def for_ai(self):
        return {"flow_id": self.id, "src_ip": self.key[2], "dst_ip": self.key[3], "features": {
            "Flow_Pkts_per_s": self.rate,
            "Flow_Byts_per_s": self.rate * self.size,
            "Pkt_Size_Avg": self.size,
            "Flow_IAT_Mean": 1 / self.rate}}  # Time between packets


@dataclass
class Event:
    """One attack, or one reaction of the network to it, as it is stored in the incident archive.
    An attack that crosses several switches is one event with one state per switch."""
    kind: str
    reason: str
    src_mac: str = None
    src_ip: str = None
    dst_ip: str = None
    rate: float = None
    probability: float = None
    decision_ms: float = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    started: float = field(default_factory=lambda: time.monotonic())
    last_seen: float = field(default_factory=lambda: time.monotonic())
    states: dict = field(default_factory=dict)  # Per switch: pending, installed, failed, monitor, limited or none

    def as_report(self):
        states = dict(self.states)
        # The worst state counts: one switch that lets the attack through is what matters
        block = next((s for s in ("failed", "pending", "monitor", "limited", "installed") if s in states.values()), "none")
        now = time.monotonic()
        return {
            # Ages instead of times: a report can arrive late, and the clocks of two computers differ
            "event_id": self.id, "kind": self.kind, "reason": self.reason,
            "age": round(now - self.started, 1), "seen_ago": round(now - self.last_seen, 1),
            "src_mac": self.src_mac, "src_ip": self.src_ip, "dst_ip": self.dst_ip, "packets_per_second": self.rate,
            "probability": self.probability, "decision_ms": self.decision_ms, "block": block,
            "switches": [str(dpid) for dpid in sorted(states)]}


# --- MAIN CONTROLLER CLASS ---
class DDoSDetectionController(app_manager.OSKenApp):
    # Specify that this controller will communicate using OpenFlow 1.3 version.
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(DDoSDetectionController, self).__init__(*args, **kwargs)
        key = host_key()
        configure_openflow(os.environ)
        # "monitor" detects and reports, but never drops anything. Meant for a first test in a new network.
        mitigation = os.environ.get("MITIGATION", "block")
        if mitigation not in ("block", "monitor"):
            raise ValueError('MITIGATION must be "block" or "monitor"')
        self.monitor_only = mitigation == "monitor"
        print(f"[Mitigation] {'monitor only, nothing is blocked' if self.monitor_only else 'attacks are blocked'}")
        self.datapaths = {}  # Stores active switches (datapaths) connected to the network.
        self.flow_stats = {}  # Per switch: previous counter values (packets/bytes/age) of each flow.
        self.measured = {}  # Per switch: the connection and the time of these values.
        self.connected = {}  # Per switch: when it connected.
        self.mac_to_port = {}  # Maps MAC addresses to their respective switch ports.
        self.home_ports = {}  # The same, but the port where each one was seen first.
        self.moved = {}  # Per switch and MAC address: when it was seen on another port than the first one.
        self.sources = {}  # Per switch, port and MAC address: when counting started and the IP addresses used since.
        self.known_addresses = {}  # Per switch and MAC address: the IP addresses and since when they are in use.
        self.openers = {}  # Per conversation: who sent the first packet, and when a packet reached us last.
        self.openers_lock = threading.Lock()
        # The flow that causes the traffic between a pair of IP addresses: when it was noticed last, the
        # flow, and its rate. Found by the evaluation thread (attacks) or from a backlog (arriving_floods).
        self.attacks = {}
        self.arriving_floods = {}
        # Per sender, pair of IP addresses, and kind of excuse: whose floods it was an echo of, and since when.
        self.excused = {}
        self.blocks = {}  # Per switch and block rule: when it was sent.
        # Per switch, port, and whether they start conversations: since when counted, and the packets.
        self.without_rule = {}
        # Per sender and receiver of packets that reached us: when they entered the network last, at which switch and
        # port first, how many we have passed on at each switch where they entered, and how many of those each
        # switch has shown us since.
        self.entries = {}
        self.arrivals = {}  # Per switch and flow: when its rule was installed, and at which port its packets arrive.
        self.caught = {}  # Per switch and MAC address: until when it may not use new IP addresses.
        self.installed = {}  # Per switch and flow: when its rule was installed and the packets handled since.
        self.new_hosts = {}  # Per switch and port: when counting started and the new hosts seen since.
        self.blocked_hosts = {}  # Per switch, port and MAC address: until when new addresses are ignored.
        self.limited_ports = set()  # Switch and port, if the rate of its packets to the controller is limited.
        self.next_cleanup = 0
        
        # Waiting for the AI takes time. Doing that in the event handlers would hold up new
        # connections, and during a flood the controller fell more than a minute behind. The
        # handlers only put the counters into this queue, and a separate thread evaluates them.
        self.stats_queue = hub.Queue()
        self.stats_requested = {}  # Per switch: when its counters were requested, or EVALUATING.
        self.stats_lock = threading.Lock()  # For stats_requested and answers
        self.answers = {}  # Per switch: the parts that have arrived for each request (transaction ID).
        self.ai_session = self._ai_session(key)  # Reuses one connection to the AI API.
        self.ai_works = True
        self.ai_pause_ends = 0

        # What the dashboard shows and stores. A separate thread sends it, so that a slow
        # dashboard does not hold up the detection.
        self.attack_lock = threading.Lock()
        self.known_attacks = {}  # Per attack: the event it was reported as.
        self.unconfirmed = {}  # Per switch and transaction ID: the event of a block rule without an answer yet.
        self.reports = hub.Queue()
        self.unsent = {}  # Per event ID: what the dashboard has not stored yet.
        self.events_per_report = EVENTS_PER_REPORT
        self.uncounted = set()  # Switches that cannot count packets.
        self.report_session = self._ai_session(key)

        # Starts the background threads to collect and evaluate intelligence upon controller startup.
        self.monitor_thread = hub.spawn(self._forever, self._monitor)
        self.evaluation_thread = hub.spawn(self._forever, self._evaluate_next)
        self.report_thread = hub.spawn(self._forever, self._send_reports)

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

    # ==========================================
    # 1. INITIAL SWITCH CONNECTION (TABLE-MISS)
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath  # Get the ID of the connected switch.
        ofproto = datapath.ofproto  # Get OpenFlow protocol constants.
        parser = datapath.ofproto_parser  # Get parser to write commands to the switch.
        
        match = parser.OFPMatch()  # No rules specified (Meaning "ALL TRAFFIC").
        # Action: "Send the packet to the controller (me)."
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        
        # Install Priority 0 (lowest) flow rule on the switch: "Ask me about everything you don't know."
        mod = parser.OFPFlowMod(datapath=datapath, priority=0, match=match, instructions=inst)
        datapath.send_msg(mod)

        # IPv6 is not supported. The switch drops it itself, so that it cannot keep the controller busy.
        datapath.send_msg(parser.OFPFlowMod(datapath=datapath, priority=IPV6_PRIORITY, match=parser.OFPMatch(eth_type=IPV6)))

    # Limits how fast the packets of one port reach the controller. If the switch does not support meters,
    # it refuses this, and the rule for all ports with priority 0 is used as before.
    def _limit_port(self, datapath, port):
        self.limited_ports.add((datapath.id, port))
        ofproto, parser = datapath.ofproto, datapath.ofproto_parser
        if port > ofproto.OFPP_MAX:
            return  # The switch itself. Its number is not allowed for a meter.
        band = parser.OFPMeterBandDrop(rate=MAX_PACKETS_PER_SECOND_AND_PORT, burst_size=MAX_PACKETS_PER_SECOND_AND_PORT)
        # After a reconnect the meter may still exist. Then the switch refuses to add it, but can change it.
        for command in (ofproto.OFPMC_ADD, ofproto.OFPMC_MODIFY):
            datapath.send_msg(parser.OFPMeterMod(datapath, command, ofproto.OFPMF_PKTPS | ofproto.OFPMF_BURST, port, [band]))
        datapath.send_msg(parser.OFPBarrierRequest(datapath))  # The rule needs the meter
        datapath.send_msg(parser.OFPFlowMod(datapath=datapath, priority=LIMIT_PRIORITY, match=parser.OFPMatch(in_port=port),
                                            instructions=self._to_controller(datapath, port)))

    # Instructions that send a packet to the controller, limited by the meter of a port if one is given.
    @staticmethod
    def _to_controller(datapath, port=None):
        ofproto, parser = datapath.ofproto, datapath.ofproto_parser
        send = parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)])
        return [send] if port is None else [parser.OFPInstructionMeter(port, ofproto.OFPIT_METER), send]

    # ==========================================
    # 2. TRACK SWITCH STATES (ALIVE/DEAD)
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        # If the switch is alive and ready for data communication, add it to the dictionary.
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[datapath.id] = datapath
            self.connected[datapath.id] = time.monotonic()
            self._forget_requests(datapath.id)  # Forget what the old connection still owed us
            # The switch may have lost its rules, so do not rely on what was installed before
            for notes in (self.installed, self.sources, self.new_hosts, self.blocked_hosts, self.without_rule):
                for key in [key for key in notes if key[0] == datapath.id]:
                    del notes[key]
        # If the switch is disconnected (dead) from the network, remove it from the dictionary.
        # The end of an old connection is often reported after the switch has connected again.
        # Only remove it if it is still the current connection, or nobody watches the switch.
        elif ev.state == DEAD_DISPATCHER:
            if self.datapaths.get(datapath.id) is datapath:
                del self.datapaths[datapath.id]
                self._forget_requests(datapath.id)

    # Whoever was connected there may appear somewhere else. The old rules would keep sending to this port
    # for as long as somebody uses them.
    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _port_status_handler(self, ev):
        msg = ev.msg
        ofproto = msg.datapath.ofproto
        if msg.reason == ofproto.OFPPR_DELETE or msg.desc.state & ofproto.OFPPS_LINK_DOWN:
            # Only hosts that were seen there first. Otherwise a forger could have the others forgotten.
            hosts = self.home_ports.get(msg.datapath.id, {})
            for mac in [mac for mac, port in hosts.items() if port == msg.desc.port_no]:
                self._forget_host(mac)
                for homes in self.home_ports.values():
                    homes.pop(mac, None)

    def _forget_requests(self, dpid):
        with self.stats_lock:
            self.stats_requested.pop(dpid, None)
            self.answers.pop(dpid, None)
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
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']  # Find which port the packet entered the switch from.
        if (datapath.id, in_port) not in self.limited_ports and not self.monitor_only:
            self._limit_port(datapath, in_port)

        eth, kind, header = read_headers(msg.data)  # Open the packet.
        if eth is None or kind == IPV6:
            return  # Too short, or sent before the switch got the rule that drops IPv6

        dst = eth.dst  # Destination MAC address
        src = eth.src  # Source MAC address
        dpid = datapath.id  # Switch ID
        if is_group_address(src):
            return  # Not allowed. Learning it would send all broadcasts to this port only.
        self._forget_old_notes()

        # If destination MAC port is known, use it; otherwise, send everywhere (FLOOD).
        out_port = self.mac_to_port.get(dpid, {}).get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        # If destination is found (not FLOOD), an IPv4 (Internet) packet gets a rule on the switch.
        # A multicast stream gets one as well, which sends it everywhere.
        is_multicast = is_group_address(dst) and dst != "ff:ff:ff:ff:ff:ff"
        needs_rule = kind == IPV4 and header is not None and (out_port != ofproto.OFPP_FLOOD or is_multicast)
        if kind == IPV4 and header is not None:
            flow = (src, dst, header.src, header.dst)
        else:
            flow = (src, dst, getattr(header, "src_ip", None), getattr(header, "dst_ip", None))  # ARP or unknown

        enters_here = self._enters_here(dpid, in_port, flow, needs_rule)
        if enters_here and self._is_one_new_host_too_many(dpid, in_port, src):
            return

        # ARP tells the address of the sender as well, and a forger can lie in both
        ipv4_pkt = header if kind == IPV4 else None
        if header is not None:
            address = header.src if kind == IPV4 else header.src_ip
            if self._uses_forged_addresses(datapath, in_port, src, address, enters_here):
                return

        # Learning Phase: Record the port for this MAC address in the dictionary.
        hosts = self.mac_to_port.setdefault(dpid, {})
        previous = hosts.pop(src, in_port)  # Put the host at the end, so that the first one is the quietest
        hosts[src] = in_port
        homes = self.home_ports.setdefault(dpid, {})
        homes[src] = homes.pop(src, in_port)
        is_home = homes[src] == in_port
        for known in (hosts, homes):
            if len(known) > MAX_KNOWN_HOSTS:
                del known[next(iter(known))]
        now = time.monotonic()
        if previous != in_port:
            if is_home:  # Somebody else has used its address meanwhile
                self._forget_rules_to(datapath, src, previous)
            else:
                self.moved[(dpid, src)] = (now, in_port)

        waiting = self._waiting_packets((dpid, *flow)) if needs_rule else 0
        if waiting > MAX_WAITING_PACKETS:
            return
        answers = needs_rule and self._answers((src, ipv4_pkt.src), (dst, ipv4_pkt.dst))
        if enters_here and waiting == 0 and not answers and self._keeps_the_controller_busy(dpid, in_port, needs_rule):
            if needs_rule:  # Otherwise its next packet would look like one that was waiting for the rule
                del self.installed[(dpid, *flow)]
            return

        # A known host on another port may be a forger, who wants to look like the one who was attacked
        if ipv4_pkt is not None and (is_home or now - self.moved.get((dpid, src), (-SOURCE_WINDOW_SECONDS,))[0] >= SOURCE_WINDOW_SECONDS):
            self._note_opener((src, ipv4_pkt.src), (dst, ipv4_pkt.dst))

        if out_port == in_port:
            return  # The receiver is behind the same port and has the packet already
        if needs_rule:
            self.arrivals[(dpid, *flow)] = (time.monotonic(), in_port)
            # Match rule: Only packets from this Source IP to this Destination IP! The MAC addresses
            # tell which hosts are really talking, also if one of them forges an IP address.
            match = parser.OFPMatch(eth_type=0x0800, eth_src=src, eth_dst=dst, ipv4_src=ipv4_pkt.src, ipv4_dst=ipv4_pkt.dst)
            inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]

            # Install the forwarding rule. The switch will handle future packets itself
            # and start COUNTING THEM IN THE BACKGROUND!
            mod = parser.OFPFlowMod(datapath=datapath, priority=FORWARD_PRIORITY, match=match, instructions=inst,
                                    idle_timeout=IDLE_SECONDS, cookie=FORWARD_COOKIE)
            datapath.send_msg(mod)
        if enters_here:
            self.entries[flow][2][dpid] += 1

        # Physically forward this first packet to its target port.
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    # Returns False if another switch has passed this packet on. Then it has been checked and counted there.
    def _enters_here(self, dpid, port, flow, needs_rule):
        now = time.monotonic()
        entry = self.entries.get(flow)
        if entry is None or now - entry[0] > ENTRY_SECONDS:
            # A switch that has lost its rules reports conversations that others still have a rule for
            if needs_rule and any(flow_id(other, flow) in self.flow_stats.get(other, ()) for other in list(self.datapaths) if other != dpid):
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
    def _keeps_the_controller_busy(self, dpid, port, is_conversation):
        now = time.monotonic()
        limit, what = ((MAX_NEW_CONVERSATIONS, "new conversations") if is_conversation else
                       (MAX_PACKETS_WITHOUT_RULE, "broadcasts or packets to unknown targets"))
        sender = (dpid, port, is_conversation)
        started, count = self.without_rule.get(sender, (now, 0))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, count = now, 0
        self.without_rule[sender] = (started, count + 1)
        if count == limit:
            reason = f"More than {limit} {what} from switch {dpid}, port {port}"
            say(f"[🛡️ DEFENSE] {reason}: {'only reported' if self.monitor_only else 'the rest is ignored'}")
            self._report(self._event("overload", (dpid, port), {dpid: "monitor" if self.monitor_only else "limited"}, reason=reason))
        return count >= limit and not self.monitor_only

    # Removes everything that is no longer needed, at most once per SOURCE_WINDOW_SECONDS. Doing it
    # for every packet would slow the controller down exactly when it is flooded.
    def _forget_old_notes(self):
        now = time.monotonic()
        if now < self.next_cleanup:
            return
        self.next_cleanup = now + SOURCE_WINDOW_SECONDS
        for dpid in [dpid for dpid, since in list(self.connected.items())
                     if dpid not in self.datapaths and now - since > FORGET_SWITCH_SECONDS]:
            for notes in (self.connected, self.measured, self.flow_stats, self.mac_to_port, self.home_ports, self.known_addresses):
                notes.pop(dpid, None)
            self.uncounted.discard(dpid)
        for notes, seconds in ((self.installed, WAITING_SECONDS), (self.sources, SOURCE_WINDOW_SECONDS), (self.entries, ENTRY_SECONDS),
                               (self.moved, SOURCE_WINDOW_SECONDS),
                               (self.new_hosts, SOURCE_WINDOW_SECONDS), (self.without_rule, SOURCE_WINDOW_SECONDS)):
            for key in [key for key, (since, *_) in notes.items() if now - since > seconds]:
                del notes[key]
        for key in [(dpid, *flow) for (dpid, *flow), (since, _) in self.arrivals.items()
                    if now - since > IDLE_SECONDS and flow_id(dpid, flow) not in self.flow_stats.get(dpid, ())]:
            del self.arrivals[key]
        for notes in (self.blocked_hosts, self.caught):
            for key in [key for key, until in list(notes.items()) if now >= until]:
                notes.pop(key, None)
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
        causes[frozenset(flow[2:])] = (now, flow, rate)

    # Notes which side started a conversation. The answers of an attacked server look like an attack
    # as well. Who spoke first tells the dashboard which of the two is the attacker.
    def _note_opener(self, sender, receiver):
        now = time.monotonic()
        pair = frozenset((sender, receiver))
        with self.openers_lock:
            note = self.openers.pop(pair, [sender, now])
            if now - note[1] > IDLE_SECONDS:
                note[0] = sender  # The rules are gone, so this is a new conversation
            note[1] = now  # _measure does the same while packets do not reach us because of a rule
            self.openers[pair] = note
            if len(self.openers) > MAX_KNOWN_HOSTS:
                del self.openers[next(iter(self.openers))]

    # Returns True if the other side has started this conversation.
    def _answers(self, sender, receiver):
        with self.openers_lock:
            return self.openers.get(frozenset((sender, receiver)), (None,))[0] == receiver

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
        evades = ip not in known and now < self.caught.get((datapath.id, mac), 0)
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
    def _forget_host(self, mac):
        for flow in [flow for flow in self.installed if mac in flow[1:3]]:
            del self.installed[flow]
        for datapath in list(self.datapaths.values()):
            self.mac_to_port.get(datapath.id, {}).pop(mac, None)
            self._delete_rules(datapath, eth_src=mac)
            self._delete_rules(datapath, eth_dst=mac)

    # A forger has used the address of this host, and rules from this time still send to the wrong port.
    # They would do so for as long as somebody uses them. All other rules stay.
    def _forget_rules_to(self, datapath, mac, port):
        for flow in [flow for flow in self.installed if flow[0] == datapath.id and flow[2] == mac]:
            del self.installed[flow]
        self._delete_rules(datapath, port, eth_dst=mac)

    # Deletes the forwarding rules with these addresses, or only those that send to this port.
    @staticmethod
    def _delete_rules(datapath, port=ofproto_v1_3.OFPP_ANY, **match):
        ofproto, parser = datapath.ofproto, datapath.ofproto_parser
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath, command=ofproto.OFPFC_DELETE, table_id=ofproto.OFPTT_ALL,
            match=parser.OFPMatch(eth_type=0x0800, **match), out_port=port, out_group=ofproto.OFPG_ANY,
            cookie=FORWARD_COOKIE, cookie_mask=0xFFFFFFFFFFFFFFFF))

    def _block_forged(self, datapath, event, port, mac, known):
        parser = datapath.ofproto_parser
        for ip in known:
            # The second rule replaces the first one. Without support for meters the first one stays.
            for instructions in (self._to_controller(datapath), self._to_controller(datapath, port)):
                datapath.send_msg(parser.OFPFlowMod(
                    datapath=datapath, priority=KNOWN_PRIORITY, hard_timeout=BLOCK_SECONDS, instructions=instructions,
                    match=parser.OFPMatch(in_port=port, eth_type=0x0800, eth_src=mac, ipv4_src=ip)))
        self._block(datapath, event, parser.OFPMatch(in_port=port, eth_type=0x0800, eth_src=mac), FORGED_PRIORITY)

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
                is_due = time.monotonic() - self.stats_requested.get(dp.id, -EVALUATING) > STATS_TIMEOUT_SECONDS
                if is_due:
                    self.stats_requested[dp.id] = time.monotonic()
            if is_due:
                self._request_stats(dp)  # Request counter data.

    # Function requesting Flow statistics from the switch.
    def _request_stats(self, datapath):
        # Half an answer is useless: the missing flows would look finished. A late answer that has
        # not started yet is still welcome, otherwise a slow switch would never be measured.
        request = datapath.ofproto_parser.OFPFlowStatsRequest(datapath)
        datapath.set_xid(request)
        with self.stats_lock:
            late = [xid for xid, parts in self.answers.get(datapath.id, {}).items() if not parts][-2:]
            self.answers[datapath.id] = {xid: [] for xid in (*late, request.xid)}
        datapath.send_msg(request)

    # ==========================================
    # 5. EXECUTIONER (BLOCKING THE ATTACK)
    # ==========================================
    # Blocks one direction of one conversation, not everything the source sends. The replies of
    # the attacked server look like an attack too, so blocking its address would make the
    # server unreachable for everyone, which is exactly what the attacker wants.
    def _block_flow(self, datapath, event, seconds):
        # Rule: Catch packets of this host from this Source IP to this Destination IP.
        key = (datapath.id, (event.src_mac, event.src_ip, event.dst_ip))
        if time.monotonic() - self.blocks.get(key, -BLOCK_SECONDS) < BLOCK_TAKES_EFFECT_SECONDS:
            return  # These packets were counted before the block took effect
        self.blocks[key] = time.monotonic()
        self._block(datapath, event, datapath.ofproto_parser.OFPMatch(
            eth_type=0x0800, eth_src=event.src_mac, ipv4_src=event.src_ip, ipv4_dst=event.dst_ip), seconds=seconds)
        say(f"[🛡️ DEFENSE] Attack from IP {event.src_ip} ({event.src_mac}) to {event.dst_ip} "
            f"{'only reported' if self.monitor_only else f'BLOCKED for {seconds} seconds'}! ({event.reason})")

    def _block(self, datapath, event, match, priority=BLOCK_PRIORITY, seconds=BLOCK_SECONDS):
        if self.monitor_only:
            event.states[datapath.id] = "monitor"
            return
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        # Action: EMPTY LIST ([]). In networking, no action means DROP the packet.
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority, match=match, instructions=inst,
                                hard_timeout=seconds)

        # A switch reports only problems with a rule. A barrier with the same transaction ID makes it
        # answer in any case: first the error, if there is one, and then "everything before is done".
        barrier = parser.OFPBarrierRequest(datapath)
        datapath.set_xid(mod)
        barrier.set_xid(mod.xid)
        event.states[datapath.id] = "pending"
        self.unconfirmed[(datapath.id, mod.xid)] = event
        if False in (datapath.send_msg(mod), datapath.send_msg(barrier)):  # The connection has just ended
            self._confirm(datapath.id, mod.xid, "failed")

    def _confirm(self, dpid, xid, state):
        event = self.unconfirmed.pop((dpid, xid), None)
        if event:
            event.states[dpid] = state
            self._report(event)
        return event

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply_handler(self, ev):
        self._confirm(ev.msg.datapath.id, ev.msg.xid, "installed")

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def _error_handler(self, ev):
        msg = ev.msg
        if (msg.type, msg.code) == (ofproto_v1_3.OFPET_METER_MOD_FAILED, ofproto_v1_3.OFPMMFC_METER_EXISTS):
            return  # Expected after a reconnect, see _limit_port
        event = self._confirm(msg.datapath.id, msg.xid, "failed")
        say(f"[!] Switch {msg.datapath.id} reports error type {msg.type}, code {msg.code}"
            + (f": the block of {event.src_ip or event.src_mac} is NOT installed" if event else ""))
        if event and event.kind == "forged":  # Its packets still arrive, so check them again
            for host in [h for h in self.blocked_hosts if h[0] == msg.datapath.id and h[2] == event.src_mac]:
                del self.blocked_hosts[host]

    # ==========================================
    # REPORTS TO THE DASHBOARD
    # ==========================================
    # Returns the event of an attack. The same attack on another switch, or seen again before its
    # block ends, belongs to the same event.
    def _event(self, kind, key, states=(), **details):
        now = time.monotonic()
        with self.attack_lock:
            for old in [k for k, event in self.known_attacks.items() if now - event.started >= BLOCK_SECONDS]:
                del self.known_attacks[old]
            event = self.known_attacks.setdefault((kind, key), Event(kind, **details))
            event.states.update(states)
            event.last_seen = now
            if details.get("rate"):
                event.rate = max(event.rate or 0, details["rate"])  # The archive shows how strong it was at most
            return event

    # The event itself is queued, not a copy, so the dashboard always gets its latest state.
    def _report(self, event):
        self.reports.put(event)

    def _send_reports(self):
        measurements = []
        try:
            item = self.reports.get(timeout=HEARTBEAT_SECONDS if not self.unsent else 0.5)
            while True:
                if isinstance(item, Event):
                    self.unsent[item.id] = item
                else:
                    measurements += item
                if len(measurements) > 400:
                    break
                item = self.reports.get_nowait()
        except hub.QueueEmpty:
            pass  # Nothing new. The heartbeat tells the dashboard that this is real silence.
        while len(self.unsent) > MAX_UNSENT_EVENTS:
            say(f"[!] An incident could not be stored and is given up: {self.unsent.pop(next(iter(self.unsent)))}")

        # The newest first: what happens now is more important than what has waited for a long time
        events = list(self.unsent.values())[-self.events_per_report:]
        now = time.monotonic()
        ages = []
        for dpid, datapath in list(self.datapaths.items()):
            connection, measured = self.measured.get(dpid, (None, 0))
            # A measurement of the last connection says nothing about this one
            since = measured if connection is datapath else self.connected.get(dpid, now)
            ages.append(max(0, now - since))  # Another thread can be faster than this one
        is_alone = self.events_per_report == 1
        try:
            response = self.report_session.post(f"{AI_URL}/report", timeout=4, allow_redirects=False, json={
                # While a refused event is searched, nothing else in the report may be the reason
                "measurements": [] if is_alone else measurements, "events": [event.as_report() for event in events],
                "controller": {"switches": len(ages), "oldest_measurement": round(max(ages, default=0), 1),
                               "ai_works": self.ai_works, "mitigation": "monitor" if self.monitor_only else "block"}})
            status = response.status_code
        except requests.RequestException as e:
            status = type(e).__name__
        # Everything except 200 is sent again with the next report. The event ID prevents a second entry
        # in the archive. 400 means that something in the report is not valid: the events are then
        # sent one by one, so that only the wrong one is lost.
        is_refused = status == 400 and is_alone
        if is_refused and events:
            say(f"[!] The dashboard refuses this incident: {events[0]}")
        if status == 200 or is_refused:
            for event in events:
                self.unsent.pop(event.id, None)
        self.events_per_report = 1 if status == 400 else min(self.events_per_report * 4, EVENTS_PER_REPORT)
        if status != 200:
            say(f"[!] The dashboard did not accept a report ({status}). Incidents waiting: {len(self.unsent)}")
            hub.sleep(1)  # Do not hurry from one failure to the next

    # ==========================================
    # 6. AI COMMUNICATION AND FEATURE EXTRACTION
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        msg = ev.msg
        if self.datapaths.get(msg.datapath.id) is not msg.datapath:
            return  # Left over from a connection that has ended
        with self.stats_lock:
            parts = self.answers.get(msg.datapath.id, {}).get(msg.xid)
            if parts is None:
                return  # The rest of an answer that was given up
            parts.append(msg.body)
            # A switch with many rules splits its answer into several messages
            if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
                self.stats_requested[msg.datapath.id] = time.monotonic()  # The next part has its own time limit
                return
            del self.answers[msg.datapath.id]
            self.stats_requested[msg.datapath.id] = EVALUATING
        self.stats_queue.put((msg.datapath, [stat for part in parts for stat in part], time.monotonic()))

    def _evaluate_next(self):
        datapath, stats, received = self.stats_queue.get()
        if self.datapaths.get(datapath.id) is not datapath:
            return  # The switch has reconnected since
        try:
            self._judge(datapath, self._measure(datapath, stats, received), received)
        finally:
            with self.stats_lock:
                if self.datapaths.get(datapath.id) is datapath:
                    self.stats_requested.pop(datapath.id, None)

    # Compares the counters with those of the last answer. Returns the flows that have sent packets since.
    def _measure(self, datapath, stats, received):
        previous = self.flow_stats.get(datapath.id, {})
        old_connection, old_received = self.measured.get(datapath.id, (datapath, received))
        current = {}
        flows = []
        # For each flow counter coming from the switch:
        for stat in stats:
            # Only consider IPv4 forwarding rules. Block rules count dropped packets.
            if stat.priority == FORWARD_PRIORITY and stat.match.get('eth_type') == 0x0800:
                src_ip = stat.match.get('ipv4_src')
                dst_ip = stat.match.get('ipv4_dst')
                src_mac, dst_mac = stat.match.get('eth_src'), stat.match.get('eth_dst')
                
                if NOT_COUNTED in (stat.packet_count, stat.byte_count):
                    if datapath.id not in self.uncounted:
                        self.uncounted.add(datapath.id)
                        say(f"[!] Switch {datapath.id} does not count packets and bytes. Attacks on it cannot be detected.")
                    continue

                # Skip if IP is missing.
                if not src_ip or not dst_ip:
                    continue

                # Every switch on the path counts the same flow separately, so the switch is part of
                # the ID. Mixing their counters produced packet rates that never existed and got
                # normal hosts blocked.
                key = (src_mac, dst_mac, src_ip, dst_ip)
                name = flow_id(datapath.id, key)  # Create flow ID (From A to B on this switch)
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
                if delta_pkts <= 0 or delta_time <= 0.01:
                    continue 
                flows.append(Flow(key, name, delta_pkts / delta_time, delta_bytes / delta_pkts))
                # The conversation goes on, although no packet reaches the controller
                address = self.known_addresses.get(datapath.id, {}).get(src_mac, {}).get(src_ip)
                if address:
                    address[1] = max(address[1], received)
                pair = frozenset(((src_mac, src_ip), (dst_mac, dst_ip)))
                with self.openers_lock:
                    note = self.openers.pop(pair, None)
                    if note:
                        note[1] = max(note[1], received)
                        self.openers[pair] = note  # At the end, because the first ones are forgotten first

        # Only flows that still exist are kept, so forged addresses cannot fill the memory
        self.flow_stats[datapath.id] = current
        self.measured[datapath.id] = (datapath, received)
        return flows

    def _judge(self, datapath, flows, received):
        # Fastest first, so that the attack itself is found before its echoes
        flows.sort(key=lambda flow: flow.rate, reverse=True)
        decisions = self._ask_ai(flows)
        confirmations = self._confirmations(flows)
        for flow, decision in zip(flows, decisions):
            if flow.key in confirmations and flow.rate <= MAX_NORMAL_PKTS_PER_S:
                decision["action"] = "allow"
        attacks = {flow.key for flow, decision in zip(flows, decisions) if decision["action"] == "drop"}
        causes = self._causes(flows, attacks)
        for flow, decision in zip(flows, decisions):
            if flow.key in causes:
                decision["reason"] = f"Causes {round(causes[flow.key])} small answers/s"
        attacks |= causes.keys()
        rates = {flow.key: flow.rate for flow in flows}

        def report(flow, kind, decision, states=()):
            src_mac, src_ip, dst_ip = flow.rule
            event = self._event(kind, flow.rule, states, src_mac=src_mac, src_ip=src_ip, dst_ip=dst_ip, rate=min(round(flow.rate), MAX_REPORTED_RATE),
                                reason=decision["reason"], probability=decision["probability"],
                                decision_ms=round((time.monotonic() - received) * 1000, 1))
            self._report(event)
            return event

        def block(flow, kind, decision, seconds=BLOCK_SECONDS):
            flow.result = "DROP"
            # The packets from before a block do not make a second incident of another kind
            is_blocked = time.monotonic() - self.blocks.get((datapath.id, flow.rule), -BLOCK_SECONDS) < BLOCK_TAKES_EFFECT_SECONDS
            if is_blocked and (kind, flow.rule) not in self.known_attacks:
                return
            self._block_flow(datapath, report(flow, kind, decision), seconds)
            if kind in ("flood", "distributed") and not self.monitor_only:
                self.caught[(datapath.id, flow.key[0])] = time.monotonic() + BLOCK_SECONDS

        # Whoever causes the echoes comes first. Otherwise the victims would be noted as the attackers.
        impostors = self._impostors([flow for flow in flows if flow.key in attacks], flows)
        for flow, decision in sorted(zip(flows, decisions), key=lambda pair: pair[0].key not in causes and pair[0].key not in impostors):
            if flow.key not in attacks:
                continue
            is_cause = flow.key in causes or flow.key in impostors
            echo_seconds = None if is_cause else self._echo(datapath.id, flow)
            if echo_seconds == 0:
                flow.result = "ECHO"
                report(flow, "echo", decision, {datapath.id: "none"})
            elif echo_seconds:
                block(flow, "echo", decision, echo_seconds)
            elif self._is_reply(flow, attacks, rates):
                block(flow, "reply", decision)
            else:
                block(flow, "flood", decision)
                self._remember(self.attacks, flow.key, time.monotonic(), impostors.get(flow.key, flow.rate))

        for flow, total in self._distributed_floods([flow for flow in flows if flow.key not in confirmations]):
            block(flow, "distributed", {"probability": None, "reason":
                  f"Part of {round(total)} small packets/s from several sources to {flow.key[3]}"})
        self._chart(datapath, flows, decisions)

    # The model does not know floods with content. But the target answers each of their packets with a
    # small one, and it takes these answers for the attack. This finds the flows that cause them.
    def _causes(self, flows, attacks):
        towards = defaultdict(list)  # Per receiver and pair of IP addresses: who sends to it
        for flow in flows:
            _, dst_mac, src_ip, dst_ip = flow.key
            towards[(dst_mac, src_ip, dst_ip)].append(flow)
        causes = {}
        for answer in flows:
            if answer.key not in attacks or answer.size >= SMALL_PACKET_BYTES:
                continue
            src_mac, dst_mac, src_ip, dst_ip = answer.key
            senders = [flow for flow in towards[(src_mac, dst_ip, src_ip)] if flow.key not in attacks]
            # Somebody else uses the address of the receiver. If that explains the answers, the
            # receiver itself is innocent, even if it is sending at the same time.
            strangers = [flow for flow in senders if flow.key[0] != dst_mac]
            owner = [flow for flow in senders if flow.key[0] == dst_mac and self._opener(answer) == (dst_mac, dst_ip)]
            for suspects in (strangers, owner):
                if sum(flow.rate for flow in suspects) >= answer.rate / 2:
                    causes.update({flow.key: answer.rate for flow in suspects if flow.rate >= answer.rate / 10})
                    break
        return causes

    # The attacks that use the IP address of somebody else, and how fast all of them together are. The target
    # sends its answers to the network card of the real owner.
    def _impostors(self, attacks, flows):
        users = defaultdict(list)  # Per receiver and pair of IP addresses: the attacks
        for flow in attacks:
            users[flow.key[1:]].append(flow)
        answered = {(src_mac, dst_ip, src_ip): dst_mac for src_mac, dst_mac, src_ip, dst_ip in (flow.key for flow in reversed(flows))}
        impostors = {}
        for (target, src_ip, dst_ip), senders in users.items():
            owner = answered.get((target, src_ip, dst_ip))
            others = [flow for flow in senders if flow.key[0] != owner] if owner else []
            impostors.update({flow.key: sum(other.rate for other in others) for flow in others})
        return impostors

    # The flows that only confirm what the other side sends, such as those of a download
    @staticmethod
    def _confirmations(flows):
        volume = {flow.key: flow.rate * flow.size for flow in flows}
        return {flow.key for flow in flows if flow.size < SMALL_PACKET_BYTES
                and volume.get(flow.opposite, 0) >= flow.rate * MIN_BYTES_PER_CONFIRMATION}

    # Many hosts can flood one target together while each of them stays below every limit. All small
    # packets to one address are added up, except confirmations. The strongest senders are stopped until
    # the rest is below the limit, so that slow normal clients of the target keep their connection.
    # A sender is a network card: splitting a flood over several IP addresses does not make it weaker.
    @staticmethod
    def _distributed_floods(flows):
        targets = defaultdict(lambda: defaultdict(list))
        for flow in flows:
            if flow.result == "ALLOW" and flow.size < SMALL_PACKET_BYTES:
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

    # Sends the measured values to the dashboard. The model is asked about every flow, but a chart with
    # hundreds of flows per second would help nobody and slow the browser down.
    def _chart(self, datapath, flows, decisions):
        if flows and self.reports.qsize() < 1000:
            self.reports.put([{
                "switch": str(datapath.id), "src_ip": flow.key[2], "dst_ip": flow.key[3], "result": flow.result,
                "packets_per_second": min(round(flow.rate), MAX_REPORTED_RATE), "probability": decision["probability"],
            } for flow, decision in list(zip(flows, decisions))[:CHARTED_FLOWS]])

    # Returns True if the flow is an answer to an attack. It is blocked like the attack, but its sender is
    # the victim. Nobody sends more answers than there were questions, so the faster side is the attacker.
    # If both are about equally fast, it is the one that opened the conversation.
    def _is_reply(self, flow, attacks, rates):
        src_mac, dst_mac, src_ip, dst_ip = flow.key
        if flow.opposite in attacks:
            other = rates[flow.opposite]
            if abs(other - flow.rate) > 0.1 * other:
                return other > flow.rate
            return self._opener(flow) == (dst_mac, dst_ip)
        _, cause, _ = self.attacks.get(frozenset((src_ip, dst_ip)), (0, None, None))
        return cause == flow.opposite

    def _opener(self, flow):
        src_mac, dst_mac, src_ip, dst_ip = flow.key
        with self.openers_lock:
            note = self.openers.get(frozenset(((src_mac, src_ip), (dst_mac, dst_ip))))
        return note[0] if note else None

    # Returns for how long to block traffic that seems to be only a reaction to a flood from somebody else:
    # not at all (0) or shortly. Returns None if it is an attack of its own.
    def _echo(self, dpid, flow):
        src_mac, dst_mac, src_ip, dst_ip = flow.key
        pair, now = frozenset((src_ip, dst_ip)), time.monotonic()
        # Whoever is blocked already must not get away with a shorter block
        with self.attack_lock:
            events = [self.known_attacks.get((kind, flow.rule)) for kind in ("flood", "reply", "distributed")]
        if any(event and now - event.started < BLOCK_SECONDS for event in events):
            return None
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

# os-ken 4 removed the "osken-manager" command, so the controller starts itself.
if __name__ == "__main__":
    app_manager.AppManager.run_apps(["sdn_controller", "os_ken.controller.ofp_handler"])
