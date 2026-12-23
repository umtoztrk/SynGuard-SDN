"""The rules on a switch, and the OpenFlow messages that install them. Three tables, so that forwarding does
not depend on security:

SECURITY  drops or limits what the detection has found. In monitor mode it lets everything through.
COUNT     counts packets that need a counter of their own. It never drops anything.
FORWARD   sends each packet to its target. One rule per conversation, and its counters are measured."""
from os_ken.ofproto import ofproto_v1_3 as ofp

SECURITY, COUNT, FORWARD = 0, 1, 2

# Priorities in SECURITY, from weak to strong
IPV6_PRIORITY = 2       # What the setting for IPv6 says
CARD_PRIORITY = 60      # Drops network cards that do not belong to a port
OWN_CARD_PRIORITY = 61  # Exception from it for the cards of this port
SLOW_PRIORITY = 70      # A limited rate for a port that has sent several floods
BLOCK_PRIORITY = 100    # Drops one conversation that is a flood

# Priorities in FORWARD. Priority 0 sends everything unknown to the controller.
LIMIT_PRIORITY = 1      # The same for one port, but with a limited rate
NATIVE_PRIORITY = 2     # Protocols that the switch forwards without the controller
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
BLOCK_COOKIE = 0x5D5 << 32          # The lower half is the number of the block
CLASS_MASK, EXACT = 0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFF

# Meters. The numbers must not overlap, and ports have at most 16 bits here.
IPV6_METERS, TARGET_METERS = 0x10000, 0x20000  # Below: one for each port, for what it sends to the controller
MAX_PORT = 0xFFFF

IPV4, ARP, IPV6 = 0x0800, 0x0806, 0x86DD
SYN, RST = (0x02, 0x12), (0x04, 0x04)  # TCP flags and mask: SYN without ACK, and RST


def add(datapath, table, priority, match, instructions, cookie, **options):
    """Returns the message that installs a rule."""
    parser = datapath.ofproto_parser
    return parser.OFPFlowMod(datapath=datapath, table_id=table, priority=priority, match=parser.OFPMatch(**match),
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


def delete(datapath, cookie, mask=EXACT, table=ofp.OFPTT_ALL, port=ofp.OFPP_ANY, **match):
    """Deletes the rules with this cookie and these addresses, or only those that send to a port."""
    parser = datapath.ofproto_parser
    datapath.send_msg(parser.OFPFlowMod(
        datapath=datapath, command=ofp.OFPFC_DELETE, table_id=table, match=parser.OFPMatch(**match),
        out_port=port, out_group=ofp.OFPG_ANY, cookie=cookie, cookie_mask=mask))


def clean(datapath, monitor_only, ipv6):
    """Deletes what an older version, the other mode or another setting has left behind. The permanent rules must
    be installed already, so that no packet is lost meanwhile. Other rules of this mode stay, so that a restarted
    controller does not interrupt anybody."""
    delete(datapath, FORWARD_COOKIE, table=SECURITY)  # Older versions had only one table
    delete(datapath, 0, table=SECURITY)
    if ipv6 != "drop" or monitor_only:
        delete(datapath, SETUP_COOKIE, table=SECURITY, eth_type=IPV6)
    if monitor_only:
        for cookie in (LIMIT_COOKIE, KNOWN_COOKIE, FORWARD_COOKIE):
            delete(datapath, cookie)
        delete(datapath, BLOCK_COOKIE, CLASS_MASK)
    else:
        delete(datapath, WATCH_COOKIE)


def setup(datapath, monitor_only, ipv6, with_normal=True):
    """Returns the permanent rules of a switch, and which of them need the switch to forward by itself."""
    rules = [
        add(datapath, SECURITY, 0, {}, [go_to(datapath, COUNT)], SETUP_COOKIE),
        add(datapath, COUNT, 0, {}, [go_to(datapath, FORWARD)], SETUP_COOKIE),
    ]
    # Something must always work, also until the switch has refused what it does not support
    rules.append(add(datapath, FORWARD, 0, {}, [output(datapath, TO_CONTROLLER)], SETUP_COOKIE))
    native = []
    if monitor_only and with_normal:
        native.append(add(datapath, FORWARD, 0, {}, [output(datapath, *SWITCH_AND_COPY)], SETUP_COOKIE))
    if ipv6 == "drop" and not monitor_only:
        rules.append(add(datapath, SECURITY, IPV6_PRIORITY, {"eth_type": IPV6}, drop(datapath), SETUP_COOKIE))
    elif with_normal:
        # The controller does not examine IPv6, so it does not have to see it
        native.append(add(datapath, FORWARD, NATIVE_PRIORITY, {"eth_type": IPV6}, [output(datapath, ofp.OFPP_NORMAL)], SETUP_COOKIE))
    return rules, native


def counters(datapath, port, ipv6):
    """Returns the rules that count the TCP connection attempts and refusals of a port, and its IPv6 packets."""
    def count(match):
        # A switch that has the rule already would keep the old number, but forget how long that took
        return add(datapath, COUNT, 1, {"in_port": port, **match}, [go_to(datapath, FORWARD)], COUNT_COOKIE, flags=ofp.OFPFF_RESET_COUNTS)
    return ([count({"eth_type": IPV4, "ip_proto": 6, "tcp_flags": value}) for value in (SYN, RST)],
            [count({"eth_type": IPV6})] if ipv6 else [])


def is_block(cookie):
    return cookie & CLASS_MASK == BLOCK_COOKIE
