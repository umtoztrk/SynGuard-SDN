"""The only file of this package that knows OpenFlow. Reads the answers of a switch as they were sent."""
import struct

from os_ken.ofproto import ofproto_v1_3 as ofp

import fast_openflow
from limits import NOT_COUNTED
import switch_rules
from telemetry.counters import ACCEPTED, DEFAULT, FINISHED, FLOW, LIMITED, RST, SYN, UNMEASURED, WIDE, Counter

MESSAGE = struct.Struct("!BBHI")           # Version, type, length, number of the question
MULTIPART = struct.Struct("!HH4x")         # Kind of answer, whether there is more
PORT = struct.Struct("!I4xQQQQQQQQQQQQII")  # OFPPortStats
PORT_FIELDS = ("port", "rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors",
               "rx_frame_errors", "rx_over_errors", "rx_crc_errors", "collisions", "duration_sec", "duration_nsec")
FLAGS = {switch_rules.SYN: SYN, switch_rules.RST: RST, switch_rules.SYN_ACK: ACCEPTED, switch_rules.FIN: FINISHED}
OTHER = "other"
FORWARDING = (FLOW, WIDE, UNMEASURED, LIMITED, DEFAULT)


def body(message, kind):
    """The part of an answer after its two headers."""
    _, message_type, length, _ = MESSAGE.unpack_from(message)
    if message_type != ofp.OFPT_MULTIPART_REPLY or length != len(message) or MULTIPART.unpack_from(message, MESSAGE.size)[0] != kind:
        raise ValueError("Not an answer of this kind")
    return message[MESSAGE.size + MULTIPART.size:]


def rules(messages):
    """All rules in the parts of one answer, read by the same code as in the controller."""
    result = []
    for message in messages:
        data, at = body(message, ofp.OFPMP_FLOW), 0
        while at < len(data):
            rule = fast_openflow.FlowCounters.parser(data, at)
            result.append(rule)
            at += rule.length
    return result


def ports(message):
    """The counters of all ports of a switch, as dictionaries."""
    data = body(message, ofp.OFPMP_PORT_STATS)
    return [dict(zip(PORT_FIELDS, PORT.unpack_from(data, at))) for at in range(0, len(data) - PORT.size + 1, PORT.size)]


def kind_of(rule):
    """What a rule counts, and for which conversation. None instead of the conversation: for all of them. Follows Detection._measure."""
    match = rule.match
    if rule.cookie in (switch_rules.COUNT_COOKIE, switch_rules.TELEMETRY_COOKIE):
        kind = FLAGS.get(match.get("tcp_flags"), OTHER)
        pair = match.get("ipv4_src"), match.get("ipv4_dst")
        return kind, pair if pair[0] else None
    if rule.priority in (switch_rules.FORWARD_PRIORITY, switch_rules.WIDE_PRIORITY) and match.get("eth_type") == switch_rules.IPV4:
        key = tuple(match.get(name) for name in ("eth_src", "eth_dst", "ipv4_src", "ipv4_dst", "ip_proto"))
        if isinstance(key[1], tuple):  # Address and mask, see ALL_MULTICAST
            key = key[0], key[1][0], *key[2:]
        if rule.priority == switch_rules.WIDE_PRIORITY:
            return WIDE, key
        return (FLOW, key) if key[2] and key[3] else (OTHER, None)
    if rule.cookie == switch_rules.WATCH_COOKIE and rule.priority == switch_rules.LIMIT_PRIORITY and rule.table_id == switch_rules.FORWARD:
        return UNMEASURED, None  # See _keeps_the_controller_busy
    return kind_of_rest(rule.table_id, rule.priority, match.get("in_port")), None


def kind_of_rest(table, priority, port):
    """Also for tables of counters that were made before these two kinds had a name."""
    if table == switch_rules.FORWARD and priority == 0:
        return DEFAULT
    return LIMITED if table == switch_rules.FORWARD and priority == switch_rules.LIMIT_PRIORITY and port is not None else OTHER


def counters(all_rules):
    """Returns the counters that the features use, whether the switch counts at all, and whether it counts all rules that send packets on."""
    result, is_counting, is_complete = [], True, True
    for rule in all_rules:
        kind, key = kind_of(rule)
        if NOT_COUNTED in (rule.packet_count, rule.byte_count):
            is_counting = is_counting and kind != FLOW
            is_complete = is_complete and kind not in FORWARDING
        elif kind != OTHER:
            result.append(Counter(kind, rule.match.get("in_port"), key, rule.packet_count, rule.byte_count, rule.duration_sec + rule.duration_nsec / 1e9))
    return result, is_counting, is_complete
