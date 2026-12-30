"""The rules on a switch, and the OpenFlow messages that install them. Four tables, so that forwarding does
not depend on security:

SECURITY  drops what the detection has found. In monitor mode it lets everything through.
LIMITS    limits the rate of a port. In monitor mode it lets everything through as well.
COUNT     counts packets that need a counter of their own. It never drops anything.
FORWARD   sends each packet to its target. One rule per conversation, and its counters are measured."""
from os_ken.ofproto import ofproto_v1_3 as ofp

import fast_openflow
from limits import BLOCK_SECONDS, MAX_RENEWALS

SECURITY, LIMITS, COUNT, FORWARD = 0, 1, 2, 3

# Priorities in SECURITY, from weak to strong
IPV6_PRIORITY = 2       # What the setting for IPv6 says
CARD_PRIORITY = 60      # Drops network cards that do not belong to a port
OWN_CARD_PRIORITY = 61  # Exception from it for the cards of this port
BLOCK_PRIORITY = 100    # Drops one conversation that is a flood

# Priorities in LIMITS
SYN_PRIORITY = 65       # A limited rate for the TCP connection attempts of a port
SLOW_PRIORITY = 70      # A limited rate for a port that has sent several floods, or for a part of it
FREE_PRIORITY = 71      # Exception from it for users who were there before

# Priorities in FORWARD. Priority 0 sends everything unknown to the controller.
LIMIT_PRIORITY = 1      # The same for one port, but with a limited rate
NATIVE_PRIORITY = 2     # Protocols that the switch forwards without the controller
ARP_PRIORITY = 3        # Like LIMIT_PRIORITY, but only for ARP to one host
BROADCAST_PRIORITY = 4  # and for broadcasts
FORGED_PRIORITY = 5     # Drops the forged addresses of a host, but not its running conversations
KNOWN_PRIORITY = 6      # Exception from it for the addresses the host really uses
WIDE_PRIORITY = 8       # All conversations between two network cards, if there are too many rules
FORWARD_PRIORITY = 10   # One rule per conversation

# Cookies mark who has installed a rule and why. OpenFlow can delete by cookie.
SETUP_COOKIE = 0x5D0
LIMIT_COOKIE = 0x5D1
COUNT_COOKIE = 0x5D2
KNOWN_COOKIE = 0x5D3
FORWARD_COOKIE = 0x5D4
WATCH_COOKIE = 0x5D6                # Forwarding rules of the monitor mode
TELEMETRY_COOKIE = 0x5D7            # Counters that only a recording needs, see telemetry/feed.py
WARNING_COOKIE = 0x5D8              # Counters that only a warning needs. Versions that do not know them ignore them
UDP_COOKIE = 0x5D9                  # The same for UDP. With the cookie above, the version before would take it for the counter of IPv6
BLOCK_COOKIE = 0x5D5 << 32          # The lower half is the number of the block
CLASS_MASK, EXACT = 0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFF

# The kinds of meters, see meter_number. The first four exist once for each port.
PORT_METER, ARP_METER, BROADCAST_METER, IPV6_METER, TARGET_METER = METER_KINDS = range(5)
MAX_PORT = 0xFFFF

EXCEPTION_SECONDS = BLOCK_SECONDS * (MAX_RENEWALS + 2)

IPV4, ARP, IPV6 = 0x0800, 0x0806, 0x86DD
EVERYONE = "ff:ff:ff:ff:ff:ff"
ALL_MULTICAST = ("01:00:5e:00:00:00", "ff:ff:ff:80:00:00")  # Address and mask: all targets of IPv4 multicast
ALL_GROUPS = ("01:00:00:00:00:00", "01:00:00:00:00:00")
SYN, RST = (0x02, 0x12), (0x04, 0x04)  # TCP flags and mask: SYN without ACK, and RST
SYN_ACK, FIN = (0x12, 0x16), (0x01, 0x07)  # Only without the flags of the two above, so a packet never fits twice
OTHER_TCP = (0x00, 0x07)  # None of SYN, RST and FIN: confirmations and content


def add(datapath, table, priority, match, instructions, cookie, **options):
    """Returns the message that installs a rule."""
    parser = datapath.ofproto_parser
    return parser.OFPFlowMod(datapath=datapath, table_id=table, priority=priority, match=fast_openflow.match(**match),
                             instructions=instructions, cookie=cookie, **options)


def go_to(datapath, table):
    return datapath.ofproto_parser.OFPInstructionGotoTable(table)


def output(datapath, *actions):
    """Sends to these ports. A pair is a port and how many bytes of the packet are needed."""
    parser = datapath.ofproto_parser
    return parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [
        parser.OFPActionOutput(*action) if isinstance(action, tuple) else parser.OFPActionOutput(action) for action in actions])


def drop(datapath):
    return [datapath.ofproto_parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]  # No action means drop


def meter_number(kind, number):
    """Two kinds never get the same number, whatever the number of the port is. The numbers stay small, because a switch
    accepts only some: Open vSwitch announces 200,000."""
    return number * len(METER_KINDS) + kind


def metered(datapath, meter, *instructions):
    return [datapath.ofproto_parser.OFPInstructionMeter(meter, ofp.OFPIT_METER), *instructions]


TO_CONTROLLER = (ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)
# In monitor mode the switch forwards every packet itself. The controller only gets the headers of a copy.
SWITCH_AND_COPY = (ofp.OFPP_NORMAL, (ofp.OFPP_CONTROLLER, 128))


def set_meter(datapath, meter, rate, is_new=False):
    """is_new: starts with counters of zero. This also deletes rules that still use the meter."""
    parser = datapath.ofproto_parser
    band = parser.OFPMeterBandDrop(rate=rate, burst_size=rate)
    # After a reconnect the meter may still exist. Then the switch refuses to add it, but can change it.
    for command in (ofp.OFPMC_DELETE, ofp.OFPMC_ADD) if is_new else (ofp.OFPMC_ADD, ofp.OFPMC_MODIFY):
        datapath.send_msg(parser.OFPMeterMod(datapath, command, ofp.OFPMF_PKTPS | ofp.OFPMF_BURST, meter, [band]))
    datapath.send_msg(parser.OFPBarrierRequest(datapath))  # The rule needs the meter


def limit_copies(datapath, rate):
    """Limits what a switch sends to the controller, but not what it forwards: OpenFlow has a meter of its own for this. rate: packets per
    second, or None for no limit."""
    parser = datapath.ofproto_parser
    if rate is None:
        return [parser.OFPMeterMod(datapath, ofp.OFPMC_DELETE, 0, ofp.OFPM_CONTROLLER, [])]
    band = parser.OFPMeterBandDrop(rate=rate, burst_size=rate)
    return [parser.OFPMeterMod(datapath, command, ofp.OFPMF_PKTPS | ofp.OFPMF_BURST, ofp.OFPM_CONTROLLER, [band]) for command in (ofp.OFPMC_ADD, ofp.OFPMC_MODIFY)]


def delete(datapath, cookie, mask=EXACT, table=ofp.OFPTT_ALL, port=ofp.OFPP_ANY, **match):
    """Deletes the rules with this cookie and these addresses, or only those that send to a port."""
    parser = datapath.ofproto_parser
    datapath.send_msg(parser.OFPFlowMod(
        datapath=datapath, command=ofp.OFPFC_DELETE, table_id=table, match=parser.OFPMatch(**match),
        out_port=port, out_group=ofp.OFPG_ANY, cookie=cookie, cookie_mask=mask))


def clean(datapath, monitor_only):
    """Deletes what an older version or the other mode has left behind. The permanent rules must be installed
    already, so that no packet is lost meanwhile. Other rules of this mode stay, so that a restarted controller
    does not interrupt anybody."""
    for cookie in (TELEMETRY_COOKIE, UDP_COOKIE):
        delete(datapath, cookie, table=COUNT)
    delete(datapath, FORWARD_COOKIE, table=SECURITY)  # Older versions had only one table
    delete(datapath, 0, table=SECURITY)
    if monitor_only:
        for cookie in (LIMIT_COOKIE, KNOWN_COOKIE, FORWARD_COOKIE):
            delete(datapath, cookie)
        delete(datapath, BLOCK_COOKIE, CLASS_MASK)
    else:
        delete(datapath, WATCH_COOKIE)


def forget_ipv6(datapath):
    """Deletes the rules of the last setting for IPv6. Two of them together would be undefined."""
    for table, cookie in ((SECURITY, SETUP_COOKIE), (LIMITS, SETUP_COOKIE), (COUNT, COUNT_COOKIE), (FORWARD, SETUP_COOKIE)):
        delete(datapath, cookie, table=table, eth_type=IPV6)


def setup(datapath, monitor_only, ipv6, with_normal=True):
    """Returns the permanent rules of a switch, and which of them need the switch to forward by itself."""
    rules = [
        add(datapath, SECURITY, 0, {}, [go_to(datapath, LIMITS)], SETUP_COOKIE),
        add(datapath, LIMITS, 0, {}, [go_to(datapath, COUNT)], SETUP_COOKIE),
        add(datapath, COUNT, 0, {}, [go_to(datapath, FORWARD)], SETUP_COOKIE),
    ]
    # Something must always work, also until the switch has refused what it does not support
    rules.append(add(datapath, FORWARD, 0, {}, [output(datapath, TO_CONTROLLER)], SETUP_COOKIE))
    native = []
    if monitor_only and with_normal:
        native.append(add(datapath, FORWARD, 0, {}, [output(datapath, *SWITCH_AND_COPY)], WATCH_COOKIE))
    if ipv6 == "drop" and not monitor_only:
        rules.append(add(datapath, SECURITY, IPV6_PRIORITY, {"eth_type": IPV6}, drop(datapath), SETUP_COOKIE))
    elif with_normal:
        # The controller does not examine IPv6, so it does not have to see it
        native.append(add(datapath, FORWARD, NATIVE_PRIORITY, {"eth_type": IPV6}, [output(datapath, ofp.OFPP_NORMAL)], SETUP_COOKIE))
    return rules, native


def counters(datapath, port, ipv6):
    """Returns the rules that count the TCP connection attempts and refusals of a port, its ends of connections, its other TCP
    packets, and its IPv6 packets."""
    def count(match, cookie=COUNT_COOKIE):
        # A switch that has the rule already would keep the old number, but forget how long that took
        return add(datapath, COUNT, 1, {"in_port": port, **match}, [go_to(datapath, FORWARD)], cookie, flags=ofp.OFPFF_RESET_COUNTS)
    tcp = {"eth_type": IPV4, "ip_proto": 6}
    return ([count({**tcp, "tcp_flags": value}) for value in (SYN, RST)], [count({**tcp, "tcp_flags": FIN})],
            # With the cookie of the others, an older version would take it for the counter of IPv6 packets and limit the port
            [count({**tcp, "tcp_flags": OTHER_TCP}, WARNING_COOKIE)],
            [count({"eth_type": IPV6})] if ipv6 else [])


def udp_counter(datapath, port=None, card=None):
    """Counts the UDP packets that a port sends, or that go to a network card, or both. A packet only fits the most exact one."""
    match = {"eth_type": IPV4, "ip_proto": 17} | ({"in_port": port} if port else {}) | ({"eth_dst": card} if card else {})
    return add(datapath, COUNT, (port is not None) + 2 * (card is not None), match, [go_to(datapath, FORWARD)], UDP_COOKIE, flags=ofp.OFPFF_RESET_COUNTS)


def uncounted_udp(datapath, service):
    """The packets of a service of the policy, in both directions, are not in the counters above. It may be as fast as the policy says."""
    server, network = str(service.address), service.clients
    clients = str(network.network_address) if network.prefixlen == 32 else (str(network.network_address), str(network.netmask))
    return [add(datapath, COUNT, 4, {"eth_type": IPV4, "ip_proto": 17, "ipv4_src": source, "ipv4_dst": target}, [go_to(datapath, FORWARD)], UDP_COOKIE)
            for source, target in ((clients, server), (server, clients))]


def telemetry_counters(datapath, port):
    """Counts how many TCP connections a port accepts. The detection does not use this."""
    return [add(datapath, COUNT, 1, {"in_port": port, "eth_type": IPV4, "ip_proto": 6, "tcp_flags": SYN_ACK}, [go_to(datapath, FORWARD)],
                TELEMETRY_COOKIE, flags=ofp.OFPFF_RESET_COUNTS)]


def exact_counters(datapath, port, src_ip, dst_ip):
    """The same for one conversation only. The counters of the port do not see these packets any more."""
    return [add(datapath, COUNT, 2, {"in_port": port, "eth_type": IPV4, "ip_proto": 6, "tcp_flags": value, "ipv4_src": src_ip, "ipv4_dst": dst_ip},
                [go_to(datapath, FORWARD)], COUNT_COOKIE, hard_timeout=BLOCK_SECONDS, flags=ofp.OFPFF_RESET_COUNTS) for value in (SYN, RST)]


def conversation(port, key):
    return dict(zip(("in_port", "eth_type", "eth_src", "eth_dst", "ipv4_src", "ipv4_dst", "ip_proto"), (port, IPV4, *key)))


def exception(datapath, port, key):
    """Somebody who is not limited. It ends with the limit, see _end_block. The time is only for the case that nobody does that."""
    return add(datapath, LIMITS, FREE_PRIORITY, conversation(port, key), [go_to(datapath, COUNT)], KNOWN_COOKIE, hard_timeout=EXCEPTION_SECONDS)


def end_exception(datapath, port, key):
    delete(datapath, KNOWN_COOKIE, table=LIMITS, **conversation(port, key))


def is_block(cookie):
    return cookie & CLASS_MASK == BLOCK_COOKIE
