"""Steady honest conversations as answers of a switch, for measurements without a network: every rule has another target, so every rule is one
window per second. Also the default rule and the counters of the ports, so that all features are calculated."""
import struct

FORWARD, PACKETS, BYTES = 3, 20, 900


def match(port, number):
    """number: which conversation. Source card and address belong to the port, the target is a new one each time."""
    source, target = bytes([0, 0, 0, 0, 1, port]), bytes([2, 0, 1, number >> 16 & 255, number >> 8 & 255, number & 255])
    here, there = bytes([10, 1, 0, port]), bytes([10, 100 + (number >> 16 & 63), number >> 8 & 255, number & 255])
    fields = (struct.pack("!II", 0x80000004, port) + struct.pack("!I", 0x80000606) + target + struct.pack("!I", 0x80000806) + source
              + struct.pack("!IH", 0x80000A02, 0x0800) + struct.pack("!IB", 0x80001401, 17) + struct.pack("!I", 0x80001604) + here + struct.pack("!I", 0x80001804) + there)
    size = 4 + len(fields)
    return struct.pack("!HH", 1, size) + fields + bytes(-size % 8)


class Steady:
    """The rules of one switch. ports: the numbers of the ports with hosts. count: conversations, the same number at each port."""
    def __init__(self, ports, count, first=0):
        self.ports = ports
        self.rules = [match(ports[n % len(ports)], first + n) for n in range(count)]
        self.default = struct.pack("!HH4x", 1, 4)

    def entries(self, seconds):
        """What the switch has counted since its start, one entry of OFPMP_FLOW after the other."""
        age, part = int(seconds), int(seconds % 1 * 1e9)
        packets = int(PACKETS * seconds)
        for one, priority, cookie, count in [*((rule, 10, 0x5D6, packets) for rule in self.rules), (self.default, 0, 0x5D6, int(2 * seconds))]:
            yield struct.pack("!HBxIIHHHH4xQQQ", 48 + len(one), FORWARD, age, part, priority, 0, 0, 0, cookie, count, BYTES * count) + one

    def port_counters(self, seconds):
        for n, port in enumerate(self.ports):
            packets = int(PACKETS * seconds) * len(range(n, len(self.rules), len(self.ports))) + (int(2 * seconds) if n == 0 else 0)
            yield struct.pack("!I4x12QII", port, packets, 0, BYTES * packets, *[0] * 9, int(seconds), int(seconds % 1 * 1e9))


def parts(entries, most=60000):
    """Splits an answer into messages, as a switch does."""
    result, size = [[]], 0
    for entry in entries:
        if size + len(entry) > most:
            result.append([])
            size = 0
        result[-1].append(entry)
        size += len(entry)
    return [b"".join(part) for part in result]
