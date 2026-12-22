# --- REQUIRED LIBRARIES ---
from os_ken.base import app_manager  # Imports OS-Ken's base application class.
from os_ken.controller import ofp_event  # Required to catch events coming from the switch.
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls  # Determines at which stages events are listened to.
from os_ken.ofproto import ofproto_v1_3  # Indicates we will use OpenFlow 1.3 protocol.
from os_ken.lib.packet import packet, ethernet, ipv4  # Used to open and read network packets (Ethernet, IP).
from os_ken.lib import hub  # Used to run infinite loops (threads) in the background.
import time  # Used to notice when a switch does not answer.
import requests  # Used to send data to the AI API (FastAPI).
from ipaddress import IPv4Address
import os
import ssl
from os_ken.controller.controller import CONF
from control_channel import host_key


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
# rejects every answer. Both look like an attack. When the flood itself is found, such echoes get
# this long to fall silent by themselves, so that the innocent host is not cut off.
ECHO_SECONDS = 5

# Ask a switch again if its counters did not arrive within this time.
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
MAX_SOURCES_PER_HOST = 10
SOURCE_WINDOW_SECONDS = 10

# New hosts accepted on one switch port within SOURCE_WINDOW_SECONDS. A flood with forged MAC
# addresses looks like thousands of new hosts. Known hosts behind the port are not affected.
MAX_NEW_HOSTS_PER_PORT = 50
# Hosts remembered per switch. The one that was quiet for the longest time is forgotten first.
MAX_KNOWN_HOSTS = 10000

FORWARD_PRIORITY = 1
BLOCK_PRIORITY = 100

# --- MAIN CONTROLLER CLASS ---
class DDoSDetectionController(app_manager.OSKenApp):
    # Specify that this controller will communicate using OpenFlow 1.3 version.
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(DDoSDetectionController, self).__init__(*args, **kwargs)
        key = host_key()
        configure_openflow(os.environ)
        self.datapaths = {}  # Stores active switches (datapaths) connected to the network.
        self.flow_stats = {}  # Per switch: previous counter values (packets/bytes/age) of each flow.
        self.new_flow_stats = {}  # Per switch: the values of the answer now being evaluated.
        self.mac_to_port = {}  # Maps MAC addresses to their respective switch ports.
        self.sources = {}  # Per switch and MAC address: when counting started and the IP addresses used since.
        # The flow that causes the traffic between a pair of IP addresses: when it was noticed first and
        # last, and the flow. Found by the evaluation thread (attacks) or from a backlog (arriving_floods).
        self.attacks = {}
        self.arriving_floods = {}
        self.installed = {}  # Per switch and flow: when its rule was installed and the packets handled since.
        self.new_hosts = {}  # Per switch and port: when counting started and the new hosts seen since.
        self.blocked_hosts = {}  # Per switch and MAC address: until when everything it sends is ignored.
        self.next_cleanup = 0
        
        # Waiting for the AI takes time. Doing that in the event handlers would hold up new
        # connections, and during a flood the controller fell more than a minute behind. The
        # handlers only put the counters into this queue, and a separate thread evaluates them.
        self.stats_queue = hub.Queue()
        self.stats_requested = {}  # Per switch: when its counters were requested, or EVALUATING.
        self.ai_session = requests.Session()  # Reuses one connection to the AI API.
        self.ai_session.trust_env = False
        self.ai_session.headers["X-Controller-Key"] = key

        # Starts the background threads to collect and evaluate intelligence upon controller startup.
        self.monitor_thread = hub.spawn(self._monitor)
        self.evaluation_thread = hub.spawn(self._evaluate_loop)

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
            self.stats_requested.pop(datapath.id, None)  # Forget what the old connection still owed us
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
                self.stats_requested.pop(datapath.id, None)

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
        
        # Ignore IPv6 packets (EtherType 34525) to reduce system load.
        if eth.ethertype == 34525: 
            return

        dst = eth.dst  # Destination MAC address
        src = eth.src  # Source MAC address
        dpid = datapath.id  # Switch ID
        self._forget_old_notes()
        if self._is_one_new_host_too_many(dpid, in_port, src):
            return

        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        if ipv4_pkt and self._uses_forged_addresses(datapath, src, ipv4_pkt.src):
            return

        # Learning Phase: Record the port for this MAC address in the dictionary.
        hosts = self.mac_to_port.setdefault(dpid, {})
        hosts.pop(src, None)  # Put the host at the end, so that the first one is the quietest
        hosts[src] = in_port
        if len(hosts) > MAX_KNOWN_HOSTS:
            del hosts[next(iter(hosts))]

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
                
                # Install Priority 1 rule. The switch will handle future packets itself 
                # and start COUNTING THEM IN THE BACKGROUND!
                mod = parser.OFPFlowMod(datapath=datapath, priority=FORWARD_PRIORITY, match=match, instructions=inst,
                                        idle_timeout=IDLE_SECONDS)
                datapath.send_msg(mod)

        # Physically forward this first packet to its target port.
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    # Returns True if a port shows more new hosts than can be real. They are ignored, not learned.
    def _is_one_new_host_too_many(self, dpid, port, mac):
        if mac in self.mac_to_port.get(dpid, {}):
            return False
        now = time.monotonic()
        started, count = self.new_hosts.get((dpid, port), (now, 0))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, count = now, 0
        self.new_hosts[(dpid, port)] = (started, count + 1)
        if count == MAX_NEW_HOSTS_PER_PORT:
            print(f"[🛡️ DEFENSE] Too many new MAC addresses on switch {dpid}, port {port}: IGNORING new ones!")
        return count >= MAX_NEW_HOSTS_PER_PORT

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
        for key in [key for key, until in self.blocked_hosts.items() if now >= until]:
            del self.blocked_hosts[key]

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
        for pair in [pair for pair, (first, _, _) in list(causes.items()) if now - first >= BLOCK_SECONDS]:
            causes.pop(pair, None)
        pair = frozenset(flow[2:])
        first, _, known = causes.get(pair, (now, now, flow))
        # A different cause gets no new time. Otherwise cooperating attackers could take turns and
        # have each other treated as echoes for ever.
        if known == flow:
            causes[pair] = (first, now, flow)

    # Returns True if the packet comes from a host that forges addresses, and blocks that host.
    def _uses_forged_addresses(self, datapath, mac, ip):
        host = (datapath.id, mac)
        now = time.monotonic()
        # Packets that were already waiting when the block was installed are dropped here, so that
        # the controller is quickly ready for others again.
        if now < self.blocked_hosts.get(host, 0):
            return True

        started, addresses = self.sources.get(host, (now, set()))
        if now - started > SOURCE_WINDOW_SECONDS:
            started, addresses = now, set()
        addresses.add(ip)
        self.sources[host] = (started, addresses)
        if len(addresses) <= MAX_SOURCES_PER_HOST:
            return False

        del self.sources[host]
        self.blocked_hosts[host] = now + BLOCK_SECONDS
        parser = datapath.ofproto_parser
        self._block(datapath, parser.OFPMatch(eth_type=0x0800, eth_src=mac))
        print(f"[🛡️ DEFENSE] Host {mac} uses forged IP addresses and is BLOCKED for {BLOCK_SECONDS} seconds!")
        return True

    # ==========================================
    # 4. STATISTICS REQUEST (RADAR) LOOP
    # ==========================================
    def _monitor(self):
        # Start infinite loop
        while True:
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
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    # ==========================================
    # 5. EXECUTIONER (BLOCKING THE ATTACK)
    # ==========================================
    # Blocks one direction of one conversation, not everything the source sends. The replies of
    # the attacked server look like an attack too, so blocking its address would make the
    # server unreachable for everyone, which is exactly what the attacker wants.
    def _block_flow(self, datapath, src_mac, src_ip, dst_ip):
        parser = datapath.ofproto_parser
        
        # Rule: Catch packets of this host from this Source IP to this Destination IP.
        self._block(datapath, parser.OFPMatch(eth_type=0x0800, eth_src=src_mac, ipv4_src=src_ip, ipv4_dst=dst_ip))
        print(f"[🛡️ DEFENSE] Attack from IP {src_ip} ({src_mac}) to {dst_ip} BLOCKED for {BLOCK_SECONDS} seconds!")

    def _block(self, datapath, match):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        # Action: EMPTY LIST ([]). In networking, no action means DROP the packet.
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]
        
        # Install the Priority 100 (HIGHEST PRIORITY) execution rule on the switch!
        mod = parser.OFPFlowMod(datapath=datapath, priority=BLOCK_PRIORITY, match=match, instructions=inst,
                                hard_timeout=BLOCK_SECONDS)
        datapath.send_msg(mod)

    # ==========================================
    # 6. AI COMMUNICATION AND FEATURE EXTRACTION
    # ==========================================
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        msg = ev.msg
        if self.datapaths.get(msg.datapath.id) is not msg.datapath:
            return  # Left over from a connection that has ended
        # A switch with many rules splits its answer into several messages
        is_last_part = not msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE
        self.stats_requested[msg.datapath.id] = EVALUATING
        self.stats_queue.put((msg.datapath, msg.body, is_last_part))

    def _evaluate_loop(self):
        while True:
            self._evaluate_next()

    def _evaluate_next(self):
        datapath, stats, is_last_part = self.stats_queue.get()
        if self.datapaths.get(datapath.id) is not datapath:
            return  # The switch has reconnected since
        try:
            self._evaluate_stats(datapath, stats)
        except Exception as e:  # One bad answer must not end the detection
            print(f"[!] Evaluation Error: {e}")
        if is_last_part:
            # Only flows that still exist are kept, so forged addresses cannot fill the memory
            self.flow_stats[datapath.id] = self.new_flow_stats.pop(datapath.id, {})
            self.stats_requested.pop(datapath.id, None)

    def _evaluate_stats(self, datapath, stats):
        previous = self.flow_stats.get(datapath.id, {})
        current = self.new_flow_stats.setdefault(datapath.id, {})
        measured = []
        # For each flow counter coming from the switch:
        for stat in stats:
            # Only consider IPv4 forwarding rules. Block rules count dropped packets.
            if stat.priority == FORWARD_PRIORITY and stat.match.get('eth_type') == 0x0800:
                src_ip = stat.match.get('ipv4_src')
                dst_ip = stat.match.get('ipv4_dst')
                src_mac, dst_mac = stat.match.get('eth_src'), stat.match.get('eth_dst')
                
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
                if curr_pkts < prev_pkts:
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
                
                # THE 4 MATHEMATICAL FEATURES REQUIRED BY AI
                flow_pkts_s = delta_pkts / delta_time    # Packets per second
                flow_byts_s = delta_bytes / delta_time   # Bytes per second
                pkt_size_avg = delta_bytes / delta_pkts  # Average Packet Size
                flow_iat_mean = delta_time / delta_pkts  # Inter-arrival time (Time between packets)

                measured.append((flow_pkts_s, flow_id, (src_mac, dst_mac, src_ip, dst_ip), {
                    "Flow_Pkts_per_s": float(flow_pkts_s),
                    "Flow_Byts_per_s": float(flow_byts_s),
                    "Pkt_Size_Avg": float(pkt_size_avg),
                    "Flow_IAT_Mean": float(flow_iat_mean)
                }))

        # Fastest first, so that the attack itself is found before its echoes
        for _, flow_id, flow, features in sorted(measured, key=lambda m: m[0], reverse=True):
            if not self._is_echo(flow):
                self._ask_ai(datapath, flow_id, flow, features)

    # Returns True if this traffic is only a reaction to a flood from a host that is not part of it.
    def _is_echo(self, flow):
        src_mac, dst_mac = flow[:2]
        for causes in (self.attacks, self.arriving_floods):
            _, last, cause = causes.get(frozenset(flow[2:]), (0, 0, flow))
            # Traffic to or from the sender of the flood concerns only the attacker and its target.
            # Blocking it hurts nobody else, and it may be the attack itself.
            if cause[0] not in (src_mac, dst_mac) and time.monotonic() - last < ECHO_SECONDS:
                return True
        return False

    def _ask_ai(self, datapath, flow_id, flow, features):
        src_mac, _, src_ip, dst_ip = flow
        # Prepare the JSON payload to send to the AI.
        payload = {"flow_id": flow_id, "src_ip": src_ip, "dst_ip": dst_ip, "features": features}

        # SEND TO API!
        try:
            # Query the Python FastAPI AI running on port 8000.
            response = self.ai_session.post("http://127.0.0.1:8000/predict", json=payload, timeout=2,
                                            allow_redirects=False)
            if response.status_code == 401:
                print("[!] Inference rejected the controller. Check CONTROLLER_API_KEY.")
                return
            if response.status_code == 200:
                data = response.json()
                # If AI says "DROP" (detected DDoS)...
                if data.get("action") == "drop":
                    # Call the Executioner for that flow immediately!
                    self._block_flow(datapath, src_mac, src_ip, dst_ip)
                    self._remember(self.attacks, flow, time.monotonic())
        except Exception as e:
            print(f"[!] API Connection Error: {e}")

# os-ken 4 removed the "osken-manager" command, so the controller starts itself.
if __name__ == "__main__":
    app_manager.AppManager.run_apps(["sdn_controller", "os_ken.controller.ofp_handler"])
