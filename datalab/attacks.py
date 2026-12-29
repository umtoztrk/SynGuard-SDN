"""The attacks of the data set, for the closed lab only. Runs inside an attacking host and sends packets that it has built itself. It
refuses to work anywhere else: session.py leaves a mark in its container, which has no network, and only addresses of the lab are allowed.

    attacks.py <begin> <what session.py wants, as JSON> <record>

The record has one line per tenth of a second with the packets that were really sent. The labels of the data set come from it."""
from array import array
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import random
import socket
import struct
import sys
import time

MARK = Path("/run/synguard-closed-lab")
LAB = IPv4Network("10.0.0.0/8")
STEP = 0.1                       # Seconds per line of the record
VARIANTS = 512                   # Different packets that are built in advance and sent in turn
RANDOM_VARIANTS = 20000          # More, if every packet has another sender
FLAGS = {"syn": 0x02, "ack": 0x10, "rst": 0x04}
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1}


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    words = array("H", data)
    if sys.byteorder == "little":
        words.byteswap()
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(rng, attack, source, flag):
    """A whole frame of attack["size"] bytes, with its Ethernet header."""
    protocol, target = PROTOCOLS[attack["group"]], IPv4Address(attack["address"]).packed
    room = max(0, attack["size"] - 34)
    if protocol == 6:
        options = {74: b"\x02\x04\x05\xb4\x04\x02\x08\x0a" + rng.randbytes(4) + b"\0\0\0\0\x01\x03\x03\x07", 66: b"\x01\x01\x08\x0a" + rng.randbytes(8),
                   62: b"\x02\x04\x05\xb4\x01\x01\x04\x02", 58: b"\x02\x04\x05\xb4"}.get(attack["size"], b"")
        head = struct.pack("!HHIIBBHHH", rng.randrange(1024, 65536), attack["port"], rng.randrange(1 << 32), rng.randrange(1 << 32) if flag != 0x02 else 0,
                           (20 + len(options)) << 2, flag, rng.choice((512, 1024, 29200, 64240)), 0, 0) + options
        body = head + bytes(max(0, room - len(head)))
        total = checksum(source + target + struct.pack("!BBH", 0, 6, len(body)) + body)
        body = body[:16] + struct.pack("!H", total) + body[18:]
    elif protocol == 17:
        body = struct.pack("!HHHH", rng.randrange(1024, 65536), attack["port"], max(8, room), 0) + rng.randbytes(max(0, room - 8))
    else:
        body = struct.pack("!BBHHH", 8, 0, 0, rng.randrange(65536), rng.randrange(65536)) + rng.randbytes(max(0, room - 8))
        body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), rng.randrange(65536), 0, 64, protocol, 0) + source + target
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex(attack["next_card"].replace(":", "")) + bytes.fromhex(attack["card"].replace(":", "")) + b"\x08\x00" + ip + body


def senders(rng, attack):
    """The source address of each packet that is built."""
    kind, own = attack["kind"], IPv4Address(attack["own"]).packed
    if kind == "syn-random":
        return [bytes([10, rng.randrange(1, 200), rng.randrange(256), rng.randrange(1, 255)]) for _ in range(RANDOM_VARIANTS)]
    if kind == "syn-neighbour":
        own = IPv4Address(attack["neighbour_address"]).packed
    return [own] * VARIANTS


def rate_at(attack, seconds):
    """Packets per second that are wanted at this moment of the attack."""
    if attack["kind"] == "pulse":
        return attack["rate"] if seconds % (attack["on"] + attack["off"]) < attack["on"] else 0
    if attack["kind"] == "ramp":  # The same factor in each second
        return attack["from_rate"] * (attack["rate"] / attack["from_rate"]) ** (seconds / attack["seconds"])
    return attack["rate"]


def run(begin, attack, record):
    rng = random.Random(attack["seed"])
    flag = FLAGS.get(attack["kind"].split("-")[0], 0x02)
    if attack["kind"] == "hidden":
        flag = 0x10  # Looks like the confirmations of the download behind which it hides
    link = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    link.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 21)
    link.bind((attack["interface"], 0))
    packets = [packet(rng, attack, source, flag) for source in senders(rng, attack)]
    upcoming = [bytes([10, 0, rng.randrange(100, 200), rng.randrange(1, 255)]) for _ in range(500)] if attack["kind"] == "rotate" else []
    counts, refused, number, owed, period = {}, 0, 0, 0.0, -1
    start, end = begin + attack["start"], begin + attack["start"] + attack["seconds"]
    time.sleep(max(0, start - time.monotonic()))
    before = time.monotonic()
    while before < end:
        now = time.monotonic()
        if upcoming and int((now - start) / attack["every"]) != period:  # Another address, and nobody knows it yet
            period = int((now - start) / attack["every"])
            packets = [packet(rng, attack, upcoming[period % len(upcoming)], flag) for _ in range(16)]
        # Who was held up for longer than this does not send everything at once
        owed += rate_at(attack, now - start) * min(now - before, 0.05)
        before = now
        sent = 0
        while owed >= 1:
            try:
                link.send(packets[number % len(packets)])
                sent += 1
            except OSError:  # The queue of the link is full
                refused += 1
            number, owed = number + 1, owed - 1
        if sent:
            step = int((now - begin) / STEP)
            counts[step] = counts.get(step, 0) + sent
        time.sleep(0.0005)
    with open(record, "w", encoding="ascii") as file:
        json.dump({"attack": attack["id"], "host": attack["host"], "step": STEP, "sent": sum(counts.values()), "refused": refused, "counts": sorted(counts.items())}, file)


def main():
    begin, attack = float(sys.argv[1]), json.loads(sys.argv[2])
    if not MARK.exists() or any(IPv4Address(attack[name]) not in LAB for name in ("address", "own")) or Path(f"/sys/class/net/{attack['interface']}/device").exists():
        sys.exit("Only for the closed lab, see datalab/README.md")
    os.nice(-5)  # It has to keep its rate, or the record of the attack says less
    run(begin, attack, sys.argv[3])


if __name__ == "__main__":
    main()
