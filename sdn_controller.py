# --- REQUIRED LIBRARIES ---
from os_ken.base import app_manager  # Imports OS-Ken's base application class.
from os_ken.controller import ofp_event  # Required to catch events coming from the switch.
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls  # Determines at which stages events are listened to.
from os_ken.ofproto import ofproto_v1_3  # Indicates we will use OpenFlow 1.3 protocol.
from os_ken.lib.packet import packet, ethernet, arp, ipv4  # Used to open and read network packets (Ethernet, IP).
from os_ken.lib import hub  # Used to run infinite loops (threads) in the background.
import time  # Used to notice when a switch does not answer.
import requests  # Used to send data to the AI API (FastAPI).
from collections import defaultdict
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import os
import ssl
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
# is blocked. So such an echo is stopped only for a short time. The controller cannot be sure: the
# "echo" may be a second attacker with the same IP address. Each repetition doubles the time.
ECHO_SECONDS = 5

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

# The confirmations of a fast download are small packets as well, and as many as in a flood. But
# each of them answers at least one full packet of the other side. A flood gets small answers.
MIN_BYTES_PER_CONFIRMATION = 1000

# After the AI did not answer, decide without it for this long, instead of waiting for every switch
AI_PAUSE_SECONDS = 5

# Rules from weak to strong. Priority 0 sends everything unknown to the controller.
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
    states: dict = field(default_factory=dict)  # Per switch: pending, installed, failed, monitor or none

    def as_report(self):
        states = dict(self.states)
        # The worst state counts: one switch that lets the attack through is what matters
        block = next((s for s in ("failed", "pending", "monitor", "installed") if s in states.values()), "none")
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
        self.sources = {}  # Per switch, port and MAC address: when counting started and the IP addresses used since.
        self.known_addresses = {}  # Per switch and MAC address: the IP addresses and since when they are in use.
        self.openers = {}  # Per conversation: who sent the first packet, and when a packet reached us last.
        # The flow that causes the traffic between a pair of IP addresses: when it was noticed first and
        # last, and the flow. Found by the evaluation thread (attacks) or from a backlog (arriving_floods).
        self.attacks = {}
        self.arriving_floods = {}
        self.echoes = {}  # Per switch and block rule: until when an echo is stopped, and for how long.
        self.caught = {}  # Per switch and MAC address: until when it may not use new IP addresses.
        self.installed = {}  # Per switch and flow: when its rule was installed and the packets handled since.
        self.new_hosts = {}  # Per switch and port: when counting started and the new hosts seen since.
        self.blocked_hosts = {}  # Per switch, port and MAC address: until when new addresses are ignored.
        self.next_cleanup = 0
        
        # Waiting for the AI takes time. Doing that in the event handlers would hold up new
        # connections, and during a flood the controller fell more than a minute behind. The
        # handlers only put the counters into this queue, and a separate thread evaluates them.
        self.stats_queue = hub.Queue()
        self.stats_requested = {}  # Per switch: when its counters were requested, or EVALUATING.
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
            for notes in (self.installed, self.sources, self.new_hosts, self.blocked_hosts):
                for key in [key for key in notes if key[0] == datapath.id]:
                    del notes[key]
        # If the switch is disconnected (dead) from the network, remove it from the dictionary.
        # The end of an old connection is often reported after the switch has connected again.
        # Only remove it if it is still the current connection, or nobody watches the switch.
        elif ev.state == DEAD_DISPATCHER:
            if self.datapaths.get(datapath.id) is datapath:
                del self.datapaths[datapath.id]
                self._forget_requests(datapath.id)

    def _forget_requests(self, dpid):
        self.stats_requested.pop(dpid, None)
        self.answers.pop(dpid, None)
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

        pkt = packet.Packet(msg.data)  # Open the packet.
        eth = pkt.get_protocols(ethernet.ethernet)[0]  # Read the Ethernet header.
        
        # IPv6 (EtherType 34525) is not supported: these packets are lost, not only ignored, because
        # the switch waits for our decision. Nothing could measure or block an attack over IPv6.
        if eth.ethertype == 34525: 
            return

        dst = eth.dst  # Destination MAC address
        src = eth.src  # Source MAC address
        dpid = datapath.id  # Switch ID
        self._forget_old_notes()
        if self._is_one_new_host_too_many(dpid, in_port, src):
            return

        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        if ipv4_pkt and self._uses_forged_addresses(datapath, in_port, src, ipv4_pkt.src):
            return

        # A host asks for addresses with ARP before it sends anything else. This is its first address.
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt and not self._addresses_of(dpid, src):
            self._addresses_of(dpid, src)[arp_pkt.src_ip] = time.monotonic()

        # Learning Phase: Record the port for this MAC address in the dictionary.
        hosts = self.mac_to_port.setdefault(dpid, {})
        hosts.pop(src, None)  # Put the host at the end, so that the first one is the quietest
        hosts[src] = in_port
        if len(hosts) > MAX_KNOWN_HOSTS:
            del hosts[next(iter(hosts))]

        if ipv4_pkt:
            self._note_opener((src, ipv4_pkt.src), (dst, ipv4_pkt.dst))

        # If destination MAC port is known, use it; otherwise, send everywhere (FLOOD).
        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        # If destination is found (not FLOOD), install an IP-based RULE on the switch!
        if out_port != ofproto.OFPP_FLOOD:
            # If it's an IPv4 (Internet) packet:
            if ipv4_pkt:
                if self._is_backlog((dpid, src, dst, ipv4_pkt.src, ipv4_pkt.dst)):
                    return
                # Match rule: Only packets from this Source IP to this Destination IP! The MAC addresses
                # tell which hosts are really talking, also if one of them forges an IP address.
                match = parser.OFPMatch(eth_type=0x0800, eth_src=src, eth_dst=dst, ipv4_src=ipv4_pkt.src, ipv4_dst=ipv4_pkt.dst)
                inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
                
                # Install the forwarding rule. The switch will handle future packets itself 
                # and start COUNTING THEM IN THE BACKGROUND!
                mod = parser.OFPFlowMod(datapath=datapath, priority=FORWARD_PRIORITY, match=match, instructions=inst,
                                        idle_timeout=IDLE_SECONDS, cookie=FORWARD_COOKIE)
                datapath.send_msg(mod)

        # Physically forward this first packet to its target port.
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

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
            self._report(self._event("new_hosts", (dpid, port), {dpid: "none"}, reason=
                         f"More than {MAX_NEW_HOSTS_PER_PORT} new MAC addresses on switch {dpid}, port {port}"))
        return count >= MAX_NEW_HOSTS_PER_PORT and not self.monitor_only

    # Removes everything that is no longer needed, at most once per SOURCE_WINDOW_SECONDS. Doing it
    # for every packet would slow the controller down exactly when it is flooded.
    def _forget_old_notes(self):
        now = time.monotonic()
        if now < self.next_cleanup:
            return
        self.next_cleanup = now + SOURCE_WINDOW_SECONDS
        for notes, seconds in ((self.installed, WAITING_SECONDS), (self.sources, SOURCE_WINDOW_SECONDS),
                               (self.new_hosts, SOURCE_WINDOW_SECONDS)):
            for key in [key for key, (since, _) in notes.items() if now - since > seconds]:
                del notes[key]
        for notes in (self.blocked_hosts, self.caught):
            for key in [key for key, until in list(notes.items()) if now >= until]:
                notes.pop(key, None)

    # Returns True for packets that a flood left behind before the rule of its flow took effect.
    def _is_backlog(self, flow):
        now = time.monotonic()
        installed, handled = self.installed.get(flow, (0, 0))
        if now - installed > WAITING_SECONDS:
            self.installed[flow] = (now, 1)
            return False
        self.installed[flow] = (installed, handled + 1)
        if handled < MAX_WAITING_PACKETS:
            return False
        if handled == MAX_WAITING_PACKETS:
            # The switch does not count this flow yet, but already counts its echoes
            self._remember(self.arriving_floods, flow[1:], now)
        return True

    # Notes a flow as the cause of the traffic between its two IP addresses.
    @staticmethod
    def _remember(causes, flow, now):
        for pair in [pair for pair, (last, _) in list(causes.items()) if now - last >= BLOCK_SECONDS]:
            causes.pop(pair, None)
        causes[frozenset(flow[2:])] = (now, flow)

    # Notes which side started a conversation. The answers of an attacked server look like an attack
    # as well. Who spoke first tells the dashboard which of the two is the attacker.
    def _note_opener(self, sender, receiver):
        now = time.monotonic()
        pair = frozenset((sender, receiver))
        note = self.openers.pop(pair, [sender, now])
        if now - note[1] > IDLE_SECONDS:
            note[0] = sender  # The rules are gone, so this is a new conversation
        note[1] = now  # _measure does the same while packets do not reach us because of a rule
        self.openers[pair] = note
        if len(self.openers) > MAX_KNOWN_HOSTS:
            del self.openers[next(iter(self.openers))]

    # Returns True if the packet comes from a host that forges addresses, and stops that host.
    # Whoever sees a packet with a forged MAC address suspects its owner. So the block must not hurt
    # the owner: it is limited to the port of the forger, and addresses that this MAC address has
    # used first or for a while keep working. That matters between switches, where both share a port.
    def _uses_forged_addresses(self, datapath, port, mac, ip):
        now = time.monotonic()
        known = self._addresses_of(datapath.id, mac)
        host = (datapath.id, port, mac)
        # Packets that were already waiting when the block was installed are dropped here, so that
        # the controller is quickly ready for others again.
        if now < self.blocked_hosts.get(host, 0):
            return ip not in known
        if now - known.get(ip, now) > SOURCE_WINDOW_SECONDS:
            return False

        started, addresses = self.sources.get(host, (now, set()))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, addresses = now, set()
        addresses.add(ip)
        self.sources[host] = (started, addresses)
        # Whoever has just been blocked for a flood must not go on with a new address
        evades = ip not in known and now < self.caught.get((datapath.id, mac), 0)
        if len(addresses) <= MAX_SOURCES_PER_HOST and not evades:
            if len(known) < MAX_SOURCES_PER_HOST:
                known.setdefault(ip, now)
            return False

        del self.sources[host]
        # The first address is trusted even if it is new: a server that has just started would be cut
        # off otherwise. A forger gains nothing from it, one address more or less is measured as usual.
        for address in [a for a, since in list(known.items())[1:] if now - since <= SOURCE_WINDOW_SECONDS]:
            del known[address]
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
            ofproto, parser = datapath.ofproto, datapath.ofproto_parser
            for match in (parser.OFPMatch(eth_type=0x0800, eth_src=mac), parser.OFPMatch(eth_type=0x0800, eth_dst=mac)):
                datapath.send_msg(parser.OFPFlowMod(
                    datapath=datapath, command=ofproto.OFPFC_DELETE, table_id=ofproto.OFPTT_ALL, match=match,
                    out_port=ofproto.OFPP_ANY, out_group=ofproto.OFPG_ANY,
                    cookie=FORWARD_COOKIE, cookie_mask=0xFFFFFFFFFFFFFFFF))

    def _block_forged(self, datapath, event, port, mac, known):
        ofproto, parser = datapath.ofproto, datapath.ofproto_parser
        to_controller = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        for ip in known:
            datapath.send_msg(parser.OFPFlowMod(
                datapath=datapath, priority=KNOWN_PRIORITY, hard_timeout=BLOCK_SECONDS,
                match=parser.OFPMatch(in_port=port, eth_type=0x0800, eth_src=mac, ipv4_src=ip),
                instructions=[parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, to_controller)]))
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
            if time.monotonic() - self.stats_requested.get(dp.id, -EVALUATING) > STATS_TIMEOUT_SECONDS:
                self.stats_requested[dp.id] = time.monotonic()
                self._request_stats(dp)  # Request counter data.

    # Function requesting Flow statistics from the switch.
    def _request_stats(self, datapath):
        # Half an answer is useless: the missing flows would look finished. A late answer that has
        # not started yet is still welcome, otherwise a slow switch would never be measured.
        late = [xid for xid, parts in list(self.answers.get(datapath.id, {}).items()) if not parts][-2:]
        request = datapath.ofproto_parser.OFPFlowStatsRequest(datapath)
        datapath.set_xid(request)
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
        self._block(datapath, event, datapath.ofproto_parser.OFPMatch(
            eth_type=0x0800, eth_src=event.src_mac, ipv4_src=event.src_ip, ipv4_dst=event.dst_ip), seconds=seconds)
        say(f"[🛡️ DEFENSE] {'Attack' if event.kind != 'echo' else 'Echo of an attack'} from IP {event.src_ip} "
            f"({event.src_mac}) to {event.dst_ip} "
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
        ages = [now - self.measured.get(dpid, (None, since))[1] for dpid, since in list(self.connected.items())
                if dpid in self.datapaths]
        try:
            response = self.report_session.post(f"{AI_URL}/report", timeout=4, allow_redirects=False, json={
                "measurements": measurements, "events": [event.as_report() for event in events],
                "controller": {"switches": len(ages), "oldest_measurement": round(max(ages, default=0), 1),
                               "ai_works": self.ai_works, "mitigation": "monitor" if self.monitor_only else "block"}})
            status = response.status_code
        except requests.RequestException as e:
            status = type(e).__name__
        # Everything except 200 is sent again with the next report. The event ID prevents a second entry
        # in the archive. 400 means that something in the report is not valid: the events are then
        # sent one by one, so that only the wrong one is lost.
        if status == 400 and len(events) == 1:
            say(f"[!] The dashboard refuses this incident: {events[0]}")
        if status == 200 or (status == 400 and len(events) == 1):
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
                flow_id = f"{datapath.id}:{src_mac}-{dst_mac}:{src_ip}-{dst_ip}"  # Create flow ID (From A to B on this switch)
                curr_bytes = stat.byte_count    # CURRENT Total Bytes
                curr_pkts = stat.packet_count   # CURRENT Total Packets
                # Age of the rule, measured by the switch together with the counters. Our own clock
                # would be wrong when replies have to wait in the queue during an attack.
                curr_time = stat.duration_sec + stat.duration_nsec / 1e9
                
                # Save current values to memory so they become "old values" in the next second. Quiet
                # flows too: otherwise the first second of an attack is averaged over the silence before.
                current[flow_id] = (curr_bytes, curr_pkts, curr_time)

                # Retrieve the data of this flow from ONE SECOND AGO.
                prev_bytes, prev_pkts, prev_time = previous.get(flow_id, (0, 0, 0))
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
                flows.append(Flow((src_mac, dst_mac, src_ip, dst_ip), flow_id, delta_pkts / delta_time, delta_bytes / delta_pkts))
                note = self.openers.get(frozenset(((src_mac, src_ip), (dst_mac, dst_ip))))
                if note:
                    note[1] = received  # The conversation goes on, although no packet reaches the controller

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

        def block(flow, kind, decision, seconds=BLOCK_SECONDS):
            src_mac, src_ip, dst_ip = flow.rule
            event = self._event(kind, flow.rule, src_mac=src_mac, src_ip=src_ip, dst_ip=dst_ip, rate=min(round(flow.rate), MAX_REPORTED_RATE),
                                reason=decision["reason"], probability=decision["probability"],
                                decision_ms=round((time.monotonic() - received) * 1000, 1))
            self._block_flow(datapath, event, seconds)
            self._report(event)
            if not self.monitor_only:
                self.caught[(datapath.id, src_mac)] = time.monotonic() + BLOCK_SECONDS

        # Whoever causes the answers comes first. Otherwise the victims would be noted as the attackers.
        for flow, decision in sorted(zip(flows, decisions), key=lambda pair: pair[0].key not in causes):
            if flow.key not in attacks:
                continue
            if flow.key not in causes and self._is_echo(flow):
                flow.result = "ECHO"
                seconds = self._echo_block(datapath.id, flow.rule)
                if seconds:
                    block(flow, "echo", decision, seconds)
                continue
            flow.result = "DROP"
            if self._is_reply(flow, attacks, rates):
                block(flow, "reply", decision)
            else:
                block(flow, "flood", decision)
                self._remember(self.attacks, flow.key, time.monotonic())

        for flow, total in self._distributed_floods([flow for flow in flows if flow.key not in confirmations]):
            flow.result = "DROP"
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
            senders = [flow for flow in towards[(src_mac, dst_ip, src_ip)] if flow.key not in attacks and (
                # Somebody else uses the address of the receiver, or the receiver has started it
                flow.key[0] != dst_mac or self._opener(answer) == (dst_mac, dst_ip))]
            if sum(flow.rate for flow in senders) >= answer.rate / 2:
                causes.update({flow.key: answer.rate for flow in senders if flow.rate >= answer.rate / 10})
        return causes

    # The flows that only confirm what the other side sends, such as those of a download
    @staticmethod
    def _confirmations(flows):
        volume = {flow.key: flow.rate * flow.size for flow in flows}
        return {flow.key for flow in flows if flow.size < SMALL_PACKET_BYTES
                and volume.get(flow.opposite, 0) >= flow.rate * MIN_BYTES_PER_CONFIRMATION}

    # Returns for how long to stop an echo, or None if it is stopped already. The counters still
    # show the packets from before the block for one more measurement.
    def _echo_block(self, dpid, rule):
        now = time.monotonic()
        for key in [key for key, (until, _) in self.echoes.items() if now - until > BLOCK_SECONDS]:
            del self.echoes[key]
        until, seconds = self.echoes.get((dpid, rule), (0, ECHO_SECONDS / 2))
        if now < until + 2:
            return None
        seconds = min(round(seconds * 2), BLOCK_SECONDS)
        self.echoes[(dpid, rule)] = (now + seconds, seconds)
        return seconds

    # Many hosts can flood one target together while each of them stays below every limit. All small
    # packets to one address are added up, except confirmations. The fastest senders are stopped until
    # the rest is below the limit, so that slow normal clients of the target keep their connection.
    @staticmethod
    def _distributed_floods(flows):
        targets = defaultdict(list)
        for flow in flows:
            if flow.result == "ALLOW" and flow.size < SMALL_PACKET_BYTES:
                targets[flow.key[3]].append(flow)
        for members in targets.values():
            total = rest = sum(flow.rate for flow in members)
            for flow in members:
                if rest <= MAX_NORMAL_PKTS_PER_S:
                    break
                rest -= flow.rate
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
        _, cause = self.attacks.get(frozenset((src_ip, dst_ip)), (0, None))
        return cause == flow.opposite

    def _opener(self, flow):
        src_mac, dst_mac, src_ip, dst_ip = flow.key
        return self.openers.get(frozenset(((src_mac, src_ip), (dst_mac, dst_ip))), (None, 0))[0]

    # Returns True if this traffic seems to be only a reaction to a flood from a host that is not part of it.
    def _is_echo(self, flow):
        src_mac, dst_mac, src_ip, dst_ip = flow.key
        if any((kind, flow.rule) in self.known_attacks for kind in ("flood", "reply", "distributed")):
            return False  # Blocked for longer already. A short block would replace that one.
        for causes in (self.attacks, self.arriving_floods):
            last, cause = causes.get(frozenset((src_ip, dst_ip)), (0, flow.key))
            # Traffic to or from the sender of the flood concerns only the attacker and its target.
            # Blocking it hurts nobody else, and it may be the attack itself.
            if cause[0] not in (src_mac, dst_mac) and time.monotonic() - last < ECHO_SECONDS:
                return True
        return False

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
