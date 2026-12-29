"""Scenarios with normal users and attackers:

basic   a slow client, a SYN flood, and a flood with the forged address of another host
forged  floods from random IP addresses, with content in the packets, and from random MAC addresses
misuse  attackers use the addresses of the server to have it blocked or to hide, and share one flood
hide    attackers use forged network cards to look like the victim of somebody else
control a broken packet, broadcasts and thousands of new conversations against the controller itself
evade   attackers change, copy and split their addresses, or hide behind a download (SG-H1 to SG-H4, SG-M1)
turn    attackers try to have the server blocked instead of themselves, or to lose a limit (S2-01, S2-02)
pairs   two attackers work together, to hide a flood or to have a user blocked (C1, C2)
users   nobody attacks: a fast transfer, video, DNS and IPv6 (SG-M2). Then floods from behind the same address
recover what a user notices when the controller, a switch or a cable fails, with an attack that is blocked meanwhile
monitor counts what arrives in a flood. Compare it with the same scenario and "plain", without a controller
blocks  what a block does: installed, dropping, deleted by hand, and expired

Uses the topology of start.sh (tree, depth 3, fanout 2) and the tools of the traffic scripts.
Run it through run.sh.
"""
import re
import subprocess
import sys
import time
from functools import partial

from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topolib import TreeTopo

SERVER = "10.0.0.2"
# hping3 cannot forge MAC addresses. Sends SYN packets with random IP addresses, and either random MAC
# addresses for 20 s, or 15 packets every 10 s with the MAC address of the server for 40 s.
# broken: one packet with a TCP option of length 0. storm and spray: 20 s of packets of the own network
# card to a host that does not exist, or to a new IP address with every packet. helper: 30 packets every 2 s
# for 30 s with the own IP address and a new MAC address. cards: 20 s from two MAC addresses with the IP of h1.
RAW_PACKETS = '''
import os, socket, struct, sys, time
card, mode = sys.argv[1:3]; steal = mode == "steal"; me = int(card[1:card.index("-")])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((card, 0))
def checksum(data):
    total = sum(struct.unpack("!10H", data)); total = (total >> 16) + (total & 0xffff)
    return ~(total + (total >> 16)) & 0xffff
def send(target, sender, source=None, address=None, options=b""):
    tcp = struct.pack("!HHIIBBHHH", 1234, 8080, 1, 0, 80 + len(options) * 4, 2, 512, 0, 0) + options
    ip = struct.pack("!BBHHHBBH", 69, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + (source or bytes([10]) + os.urandom(3)) + (address or bytes([10, 0, 0, target]))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    s.send(bytes([0, 0, 0, 0, 0, target]) + sender + struct.pack("!H", 0x0800) + ip + tcp)
def ping(sender, source):  # An echo request of 98 bytes. The payload is zero, so the checksum is simple.
    ip = struct.pack("!BBHHHBBH", 69, 0, 84, 1, 0, 64, 1, 0) + source + bytes([10, 0, 0, 2])
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes([0, 0, 0, 0, 0, 2]) + sender + struct.pack("!H", 0x0800) + ip + struct.pack("!BBHHH", 8, 0, 0xf7ff, 0, 0) + bytes(56)
own = dict(sender=bytes([0, 0, 0, 0, 0, me]), source=bytes([10, 0, 0, me]))
def limited(rate, seconds):  # Yields for each packet, not faster than this many per second
    begin, count = time.time(), 0
    while True:
        now = time.time() - begin
        if now > seconds: break
        while count < now * rate:
            yield now, count
            count += 1
        time.sleep(0.0005)
    print(f"{count} sent")
if mode == "as":  # UDP with any address: <rate> <seconds> <host that gets it> <from> <to> <bytes>
    rate, seconds, to, size = int(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]), int(sys.argv[8])
    ip = struct.pack("!BBHHHBBH", 69, 0, size - 14, 1, 0, 64, 17, 0) + socket.inet_aton(sys.argv[6]) + socket.inet_aton(sys.argv[7])
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    packet = bytes([0, 0, 0, 0, 0, to]) + own["sender"] + struct.pack("!H", 0x0800) + ip + struct.pack("!HHHH", 1234, 5302, size - 34, 0) + bytes(size - 42)
    for _ in limited(rate, seconds): s.send(packet)
    sys.exit()
if mode in ("target", "card", "copy", "split", "cards40", "syn", "pings", "random"):
    rate, seconds = int(sys.argv[3]), float(sys.argv[4])
    pings = [ping(own["sender"], bytes([10, 0, 6, 40 + n])) for n in range(3)]
    for now, n in limited(rate, seconds):
        step = int(now / 0.3)
        if mode == "target": send(2, address=bytes([10, 0, 7, step % 250]), **own)
        elif mode == "card": send(2, bytes([2, 0, 0, 0, 2, step % 250]), own["source"])
        elif mode == "copy": send(2, bytes([0, 0, 0, 0, 0, 1]), bytes([10, 0, 0, 1]))
        elif mode == "split": send(2, own["sender"], bytes([10, 0, 6, me * 10 + n % 3]))
        elif mode == "cards40": send(2, bytes([2, 0, 0, 0, 3, n % 40]), bytes([10, 0, 5, n % 40]))
        elif mode == "syn": send(2, **own)
        elif mode == "pings": s.send(pings[n % 3])
        elif mode == "random": send(2, own["sender"])
    sys.exit()
if mode == "broken":
    for target in (2, 3, 99): send(target, options=bytes([99, 0, 0, 0]), **own)
    sys.exit()
if mode == "helper":
    for n in range(15):
        for _ in range(30): send(2, bytes([2, 0, 0, 0, 0, n]), own["source"])
        time.sleep(2)
    sys.exit()
end, sent = time.time() + (40 if steal else 20), 0
while mode == "cards" and time.time() < end:
    send(2, bytes([2, 0, 0, 0, 1, 100 + sent % 2]), bytes([10, 0, 0, 1])); sent += 1
while mode in ("storm", "spray") and time.time() < end:
    send(99, **own) if mode == "storm" else send(2, address=bytes([10, 50]) + struct.pack("!H", sent % 65536), **own)
    sent += 1
if sent: print(f"   {sent} packets sent")
while time.time() < end:
    if steal:
        for _ in range(15): send(3, bytes([0, 0, 0, 0, 0, 2])); time.sleep(0.02)
        time.sleep(10)
    else:
        send(2, bytes([2]) + os.urandom(5))
'''
# Real connections and streams. serve: a TCP server that sends or receives as fast as it can, and a UDP server that
# answers. pull and push: seconds. They print the packets of full size per second, and the longest pause.
STREAMS = '''
import socket, sys, threading, time
mode, seconds = sys.argv[1], float(sys.argv[2])
def pump(s, sends):
    data = bytes(65536)
    try:
        while s.sendall(data) is None if sends else s.recv(65536): pass
    except OSError: pass
def answer(s):
    while True:
        data, peer = s.recvfrom(2048); s.sendto(data, peer)
if mode == "serve":
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("", 5300)); threading.Thread(target=answer, args=(u,), daemon=True).start()
    six = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); six.bind(("::", 5301)); threading.Thread(target=answer, args=(six,), daemon=True).start()
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sink.bind(("", 5302))
    l = socket.create_server(("", 9000))
    while True:
        s, _ = l.accept(); threading.Thread(target=pump, args=(s, s.recv(1) == b"D"), daemon=True).start()
end, total, last, pause = time.time() + seconds, 0, time.time(), 0
if mode in ("pull", "push"):
    s = socket.create_connection(("10.0.0.2", 9000), 5); s.sendall(b"D" if mode == "pull" else b"U"); s.settimeout(1); data = bytes(65536)
    while time.time() < end:
        try: total += len(s.recv(65536)) if mode == "pull" else s.send(data)
        except TimeoutError: continue
        now = time.time(); pause = max(pause, now - last); last = now
    pause = max(pause, time.time() - last)
    print(f"{total * 8 / seconds / 1e6:.0f} Mbit/s, {total / 1448 / seconds:.0f} full packets/s, longest pause {pause:.2f} s")
else:  # ask <seconds> <rate> <address> <size>: UDP questions. With port 5302 nobody answers.
    rate, host, port, size = int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), int(sys.argv[6])
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM); s.setblocking(False); s.connect((host, port))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    begin, sent, got = time.time(), 0, 0
    def read():
        n = 0
        try:
            while s.recv(2048): n += 1
        except OSError: pass
        return n
    while time.time() < end:
        while sent < (time.time() - begin) * rate:
            try: s.send(bytes(size)); sent += 1
            except OSError: break
        got += read(); time.sleep(0.0005)
    time.sleep(0.3); got += read()
    print(f"{sent} sent" + (f", {got} answered ({got / max(sent, 1):.1%})" if port != 5302 else ""))
'''
PLAIN = sys.argv[-1] == "plain"  # Without a controller: every switch works like an ordinary one
net = Mininet(
    topo=TreeTopo(depth=3, fanout=2),
    controller=None if PLAIN else lambda name: RemoteController(name, ip="127.0.0.1", port=6653),
    switch=partial(OVSSwitch, protocols="OpenFlow13", failMode="standalone" if PLAIN else "secure"),
    autoSetMacs=True,
)
net.start()
if not PLAIN:
    net.waitConnected(timeout=15)
start = time.time()


def run(host, command):
    return net.get(host).cmd(command)


def reaches_server(host):
    code = run(host, f"curl -s -o /dev/null -m 2 -w '%{{http_code}}' http://{SERVER}:8080").strip()[-3:]
    return "ok" if code == "200" else "--"


def dump(switch):
    return subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch.name], capture_output=True, text=True).stdout


def blocked():
    flows = "".join(dump(s) for s in net.switches)
    names = set()
    # 100: one conversation, 70 and 65: a limited rate, 60: other network cards at a port, 5: the forged addresses of one host
    for priority, rule in re.findall(r"priority=(100|70|65|60|5),(\S*)", flows):
        part = dict(re.findall(r"(in_port|dl_src|dl_dst|nw_src|nw_dst)=\"?([\w.:-]+)", rule))
        # Mininet numbers the network cards like the hosts, so h4 has 00:00:00:00:00:04
        sender = f"h{int(part['dl_src'][-2:], 16)}" if "dl_src" in part else None
        if priority == "5" and "in_port" in part:  # Newer versions block a forger on its port only, and not the owner of the address
            names.add(f"new addresses with the MAC of {sender} on one port")
            continue
        if priority in ("70", "65", "60"):
            names.add({"70": "limited: ", "65": "new connections limited: ", "60": "other cards at "}[priority] + (sender or f"port {part.get('in_port')}"))
            continue
        address = part.get("nw_src", "").replace("10.0.0.", "h") or None
        name = f"{sender} as {address}" if sender and address and sender != address else address or sender
        only = " (new connections)" if "tcp_flags" in rule else ""
        names.add(f"{name}->{part['nw_dst'].replace('10.0.0.', 'h') if 'nw_dst' in part else 'everyone'}{only}")
    return sorted(names), len(re.findall(r"priority=10?,(?:ip|tcp|udp|icmp),", flows)) // len(net.switches)


def report(hosts=("h1", "h3", "h5", "h8", "h4")):
    status = "  ".join(f"{h}:{reaches_server(h)}" for h in hosts)
    names, rules = blocked()
    shown = ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
    print(f"{time.time() - start:5.0f}s  {status}  rules/switch:{rules:6}  blocked: {shown or '-'}", flush=True)


def basic():
    print("== h5 sends 8 small packets, one every 2 seconds (no attack)", flush=True)
    run("h5", f"hping3 -A -p 8080 -i 2 -c 8 {SERVER} >/dev/null 2>&1")
    time.sleep(3)
    report()

    print("== SYN flood: h4 for 40 s, h6 for 10 s with the forged address of h1", flush=True)
    run("h4", f"timeout 40 hping3 -S -p 8080 --flood {SERVER} >/dev/null 2>&1 &")
    run("h6", f"timeout 10 hping3 -S -p 8080 --flood -a 10.0.0.1 {SERVER} >/dev/null 2>&1 &")
    attack_start = time.time()
    while time.time() - attack_start < 42:
        time.sleep(6)
        report()

    print("== attacks are over", flush=True)
    for _ in range(9):
        time.sleep(12)
        report()


def forged():
    print("== h6 floods for 20 s from random forged addresses", flush=True)
    run("h6", f"timeout 20 hping3 -S -p 8080 --flood --rand-source {SERVER} >/dev/null 2>&1 &")
    for _ in range(6):
        time.sleep(8)
        report()

    print("== h4 floods for 25 s with 20 bytes of content per packet", flush=True)
    run("h4", f"timeout 25 hping3 -S -d 20 -p 8080 --flood {SERVER} >/dev/null 2>&1 &")
    for _ in range(3):
        time.sleep(8)
        report()

    print("== h6 floods for 20 s from random MAC and IP addresses", flush=True)
    run("h6", "python3 /tmp/raw.py h6-eth0 flood >/tmp/raw.log 2>&1 &")
    for _ in range(4):
        time.sleep(7)
        report()

    print("== attacks are over", flush=True)
    for _ in range(6):
        time.sleep(12)
        report()
    print(run("h6", "cat /tmp/raw.log"), end="")


def misuse():
    everyone = ("h1", "h3", "h5", "h8", "h4")
    for thief, where in (("h1", "on the switch of the server"), ("h6", "far away")):
        print(f"== {thief} ({where}) uses the MAC address of the server with random IP addresses", flush=True)
        run(thief, f"python3 /tmp/raw.py {thief}-eth0 steal >/tmp/raw.log 2>&1 &")
        for _ in range(6):
            time.sleep(5)
            report(everyone)
        time.sleep(10)
        print(run(thief, "cat /tmp/raw.log"), end="")

    print("== h4 floods h3 for 15 s with the IP address of the server", flush=True)
    run("h4", f"timeout 15 hping3 -S -p 8080 --flood -a {SERVER} 10.0.0.3 >/dev/null 2>&1 &")
    for _ in range(3):
        time.sleep(5)
        report(everyone)

    print("== h4 floods the server for 10 s with 100 bytes of content and the IP address of h1", flush=True)
    run("h4", f"timeout 10 hping3 -S -d 100 -p 8080 -i u40 -a 10.0.0.1 {SERVER} >/dev/null 2>&1 &")
    for _ in range(3):
        time.sleep(5)
        report(everyone)

    print("== seven hosts flood the server together for 25 s, each below the limit of the model", flush=True)
    for host in ("h1", "h3", "h4", "h5", "h6", "h7", "h8"):
        run(host, f"timeout 25 hping3 -q -S -p 8080 -i u70 {SERVER} >/tmp/{host}.log 2>&1 &")
    for _ in range(5):
        time.sleep(5)
        report(())
    print("   packets sent: " + ", ".join(run("h1", "grep -ho '[0-9]* packets tr[a-z]*' /tmp/h?.log").split("\r\n")), flush=True)

    print("== attacks are over", flush=True)
    for _ in range(6):
        time.sleep(12)
        report(everyone)


def arriving():
    return int(run("h2", "cat /sys/class/net/h2-eth0/statistics/rx_packets").split()[-1])


def hide():
    for what, commands in (
        ("h4 floods the server for 30 s, and sends some packets from other network cards with its own IP address",
         (("h4", f"timeout 30 hping3 -S -p 8080 --flood {SERVER} >/dev/null 2>&1 &"), ("h4", "python3 /tmp/raw.py h4-eth0 helper >/tmp/raw.log 2>&1 &"))),
        ("h6 floods the server for 20 s with the IP address of h1, from two forged network cards",
         (("h6", "python3 /tmp/raw.py h6-eth0 cards >/tmp/raw.log 2>&1 &"),)),
    ):
        print(f"== {what}", flush=True)
        for host, command in commands:
            run(host, command)
        for _ in range(7):
            before, since = arriving(), time.time()
            time.sleep(4)
            print(f"      the server receives {(arriving() - before) / (time.time() - since):7.0f} packets/s", flush=True)
            report()
        time.sleep(35)  # the blocks end
    print("== attacks are over", flush=True)
    report()


# Hosts that have never talked to each other need the controller for their first packet
strangers = iter([(a, b) for a in (5, 8, 6, 3, 7, 1) for b in (1, 3, 5, 6, 7, 8) if a < b or a - b > 2])


def first_contact():
    a, b = next(strangers)
    answer = re.search(r"time=([\d.]+) ms", run(f"h{a}", f"ping -c 1 -W 5 10.0.0.{b}"))
    where = " (through the switch of h4)" if {a, b} & {3, 4} else ""
    print(f"{time.time() - start:5.0f}s  first packet from h{a} to h{b}: {answer[1] + ' ms' if answer else 'no answer within 5 s'}{where}", flush=True)


def control():
    for _ in range(2):
        first_contact()
    print("== h4 sends three packets with a TCP option of length 0", flush=True)
    run("h4", "python3 /tmp/raw.py h4-eth0 broken")
    for _ in range(3):
        time.sleep(1)
        first_contact()
    for mode, what in (("storm", "packets to a host that does not exist"), ("spray", "a packet to a new IP address each time")):
        print(f"== h4 sends {what} for 20 s", flush=True)
        run("h4", f"python3 /tmp/raw.py h4-eth0 {mode} >/tmp/raw.log 2>&1 &")
        for _ in range(4):
            time.sleep(3)
            first_contact()
        time.sleep(12)
        print(run("h4", "cat /tmp/raw.log"), end="")
    print("== attacks are over", flush=True)
    time.sleep(12)
    first_contact()
    report()


def start_streams():
    with open("/tmp/streams.py", "w") as f:
        f.write(STREAMS)
    for host in net.hosts:  # Packets of the size that a real network has, not 64 KB
        host.cmd(f"ethtool -K {host.name}-eth0 tso off gso off gro off >/dev/null 2>&1; ip -6 addr add fd00::{host.name[1:]}/64 dev {host.name}-eth0 nodad")
    run("h2", "python3 /tmp/streams.py serve 0 >/tmp/serve.log 2>&1 &")
    time.sleep(1)


def background(host, command, log):
    run(host, f"{command} >/tmp/{log}.log 2>&1 &")


def result(log):
    return open(f"/tmp/{log}.log").read().strip().replace("\n", " ")


def evade():
    """Each attacker uses its port only once, so no attack profits from the block of an earlier one."""
    start_streams()
    for host, mode, rate, what in (
        ("h3", "target", 40000, "SG-H1: 40,000 packets/s to another IP address every 0.3 s"),
        ("h4", "card", 40000, "SG-H1: 40,000 packets/s from another network card every 0.3 s"),
        ("h5", "split", 48000, "SG-H2: 48,000 packets/s from three addresses"),
        ("h6", "syn", 5000, "SG-H2: 5,000 connection attempts/s"),
        ("h7", "cards40", 48000, "SG-H3: 48,000 packets/s from 40 network cards"),
        ("h8", "copy", 40000, "SG-M1: 40,000 packets/s with the MAC and IP address of h1"),
    ):
        background("h1", f"python3 /tmp/streams.py ask 10 300 {SERVER} 5300 64", "honest")
        before = arriving()
        background(host, f"python3 /tmp/raw.py {host}-eth0 {mode} {rate} 9", "attack")
        time.sleep(11.5)
        honest, sent = result("honest"), int(re.search(r"(\d+) sent", result("attack"))[1])
        flood = max(0, arriving() - before - int(honest.split()[0]) - 100)  # about 100 for the web pages
        print(f"== {what}\n      {flood / sent * 9:.1f} of 9 seconds of the flood arrived. h1 meanwhile: {honest}", flush=True)
        report(("h1",))
    print("== SG-H4: h1 downloads for 14 s. After 4 s it also sends 30,000 connection attempts/s to the same server for 8 s", flush=True)
    background("h1", "python3 /tmp/streams.py pull 14", "download")
    time.sleep(4)
    background("h1", "python3 /tmp/raw.py h1-eth0 syn 30000 8", "attack")
    time.sleep(11.5)
    print("      the download: " + result("download"), flush=True)
    report(("h3", "h5"))
    run("h2", "ss -s > /tmp/ss.log")


def turn():
    start_streams()

    def attack(what, host, command, seconds):
        print(f"== {what}", flush=True)
        background("h1", f"python3 /tmp/streams.py pull {seconds}", "download")
        background("h5", f"python3 /tmp/streams.py ask {seconds} 300 {SERVER} 5300 64", "honest")
        background(host, command, "attack")
        for _ in range(3):
            time.sleep(seconds / 3)
            report(("h1", "h5"))
        time.sleep(1)
        print(f"      h1 downloads from the server: {result('download')}\n      h5 asks the server: {result('honest')}", flush=True)
    for n in range(3):
        run("h4", f"ip addr add 10.0.6.{40 + n}/8 dev h4-eth0")
        run("h2", f"ping -c 1 -W 2 10.0.6.{40 + n}")
    attack("S2-01: h2 has sent a ping to three addresses of h4. Then h4 sends 120,000 pings/s from them", "h4", "python3 /tmp/raw.py h4-eth0 pings 120000 20", 21)
    print("      the attacker: " + result("attack"), flush=True)
    before = arriving()
    attack("S2-02: h6 floods, and pulls its cable every 4 s to get a new network card address", "h6",
           "for n in 1 2 3 4 5 6; do ip link set h6-eth0 down; ip link set h6-eth0 address 02:00:00:00:06:0$n; ip link set h6-eth0 up; "
           "python3 /tmp/raw.py h6-eth0 target 40000 3.6; done", 24)
    sent = sum(map(int, re.findall(r"(\d+) sent", result("attack"))))
    print(f"      {arriving() - before} of {sent} packets of the attacker arrived (with the answers for the download)", flush=True)


def pairs():
    start_streams()
    raw = "python3 /tmp/raw.py {0}-eth0 as "
    background("h5", f"python3 /tmp/streams.py ask 24 300 {SERVER} 5300 64", "honest")
    background("h4", raw.format("h4") + f"20 4 2 10.0.0.4 {SERVER} 80", "first")
    background("h6", raw.format("h6") + f"16000 22 4 {SERVER} 10.0.0.4 1400", "questions")
    background("h6", raw.format("h6") + f"300 22 2 10.0.0.4 {SERVER} 80", "decoys")
    time.sleep(4)
    before = arriving()
    background("h4", raw.format("h4") + f"30000 15 2 10.0.0.4 {SERVER} 80", "attack")
    time.sleep(16)
    flood, sent = max(0, arriving() - before - 16 * 600 - 100), int(re.search(r"(\d+) sent", result("attack"))[1])
    report(("h1", "h5"))
    time.sleep(6)
    print(f"== C1: h4 sends 30,000 packets/s for 15 s. h6 sends it 16,000/s with the address of the server, so that they look like answers\n"
          f"      {flood / sent * 15:.1f} of 15 seconds of the flood arrived. h5 meanwhile: {result('honest')}", flush=True)
    # The user has an address that is not the first one of its network card
    run("h8", f"ip addr add 10.0.6.88/8 dev h8-eth0; ip route add {SERVER}/32 dev h8-eth0 src 10.0.6.88")
    background("h8", f"python3 /tmp/streams.py ask 25 300 {SERVER} 5300 64", "honest")
    time.sleep(4)
    background("h7", raw.format("h7") + f"100 20 1 {SERVER} 10.0.6.88 80", "questions")
    background("h1", raw.format("h1") + f"5500 20 2 10.0.6.88 {SERVER} 1400", "attack")
    for _ in range(2):
        time.sleep(9)
        report(("h3", "h5"))
    time.sleep(5)
    print(f"== C2: h1 sends 5,500 packets/s with the second address of h8, and h7 sends it 100/s with the address of the server\n      h8 meanwhile: {result('honest')}", flush=True)


def users():
    start_streams()
    streams = (("h1", "push 15", "fast upload, on the switch of the server"), ("h5", "pull 15", "fast download, through five switches"),
               ("h3", f"ask 15 5000 {SERVER} 5302 1370", "video: 5,000 packets/s without an answer"),
               ("h7", f"ask 15 8000 {SERVER} 5300 64", "8,000 DNS questions/s"), ("h8", "ask 15 1000 fd00::2 5301 200", "IPv6: 1,000 questions/s"))
    print("== five users for 15 s, nobody attacks", flush=True)
    for host, what, _ in streams:
        background(host, f"python3 /tmp/streams.py {what}", host)
    time.sleep(17)
    for host, _, name in streams:
        print(f"      {host}, {name}: {result(host)}", flush=True)
    report()
    print("== h4 is a router: a download of 15 s. After 3 s, 5,000 connection attempts/s from behind it, each with another address", flush=True)
    background("h4", "python3 /tmp/streams.py pull 15", "download")
    background("h4", "python3 /tmp/streams.py ask 15 200 10.0.0.2 5300 64", "questions")
    time.sleep(3)
    background("h4", "python3 /tmp/raw.py h4-eth0 random 5000 10", "flood")
    for _ in range(3):
        time.sleep(3)
        report(("h1", "h5"))
    time.sleep(5)
    print(f"      the download: {result('download')}\n      other questions: {result('questions')}", flush=True)
    print("== a download of 20 s. After 5 s somebody else behind the same address floods the server for 10 s", flush=True)
    background("h4", "python3 /tmp/streams.py pull 20", "download")
    background("h4", "python3 /tmp/streams.py ask 20 200 10.0.0.2 5300 64", "questions")
    time.sleep(5)
    background("h4", f"timeout 10 hping3 -S -p 8080 --flood {SERVER}", "flood")
    for _ in range(3):
        time.sleep(4)
        report(("h1", "h5"))
        code = run("h4", "curl -s -o /dev/null -m 2 -w '%{http_code}' http://10.0.0.1:8081").strip()[-3:]
        print(f"      h4 opens a new connection to another server: {'ok' if code == '200' else 'fails'}", flush=True)
    time.sleep(5)
    print(f"      the download: {result('download')}\n      other questions: {result('questions')}", flush=True)


def recover():
    start_streams()

    def watch(what, change):
        """h1 asks the server 200 times per second for 12 s. After 3 s something fails."""
        background("h1", f"python3 /tmp/streams.py ask 12 200 {SERVER} 5300 64", "honest")
        time.sleep(3)
        change()
        time.sleep(10)
        print(f"== {what}\n      h1: {result('honest')}", flush=True)

    def controller(seconds):
        subprocess.run("pkill -9 -f '^python sdn_controller.py'", shell=True, check=False)
        time.sleep(seconds)
        subprocess.Popen("cd /lab && python sdn_controller.py >> /tmp/controller.log 2>&1", shell=True)

    def reconnect(switch):  # Without removing its controller, because Open vSwitch would then delete all rules
        subprocess.run(["ovs-vsctl", "set-controller", switch, "tcp:127.0.0.1:6654"], check=False)
        time.sleep(3)
        subprocess.run(["ovs-vsctl", "set-controller", switch, "tcp:127.0.0.1:6653"], check=False)

    def cable(host, switch):
        net.configLinkStatus(host, switch, "down")
        time.sleep(1)
        net.configLinkStatus(host, switch, "up")
    watch("nothing fails", lambda: None)
    background("h4", "python3 /tmp/raw.py h4-eth0 syn 30000 110", "attack")
    time.sleep(3)
    watch("h4 attacks and is blocked", lambda: None)
    watch("the controller is ended with kill -9 and starts again after 3 s", lambda: controller(3))
    report()
    watch("the switch of h1 loses its controller for 3 s", lambda: reconnect("s3"))
    watch("the cable of h5 is pulled for a second", lambda: cable("h5", "s6"))
    watch("the cable of h1 itself is pulled for a second", lambda: cable("h1", "s3"))
    report()


def monitor():
    start_streams()
    print("== for 10 s: 30,000 SYN packets/s, 5,000 of them each with another IP address, a copied address, and IPv6", flush=True)
    before = arriving()
    parts = {"flood": ("h4", "raw.py h4-eth0 syn 25000 10"), "forged": ("h6", "raw.py h6-eth0 split 5000 10"), "copied": ("h3", "raw.py h3-eth0 copy 300 10"),
             "ipv6": ("h8", "streams.py ask 10 2000 fd00::2 5301 200"), "questions": ("h5", f"streams.py ask 10 2000 {SERVER} 5300 64")}
    for name, (host, command) in parts.items():
        background(host, f"python3 /tmp/{command}", name)
    time.sleep(12)
    sent = sum(int(re.search(r"(\d+) sent", result(name))[1]) for name in parts)
    print(f"      {sent} packets sent, {arriving() - before} arrived at the server (with the web pages of the others)", flush=True)
    for name in ("ipv6", "questions"):
        print(f"      {name}: {result(name)}", flush=True)
    report()
    drops = [line.strip() for s in net.switches for line in dump(s).splitlines() if "actions=drop" in line or "meter:" in line]
    print(f"      rules that drop or limit something: {len(drops)}", flush=True)


def blocks():
    def rules():
        found = [re.search(r"n_packets=(\d+).*priority=(\d+)", line) for line in dump(net.get("s4")).splitlines() if re.search(r"priority=(100|70|60),", line)]
        return ", ".join(f"priority {m[2]}: {m[1]} packets dropped" for m in found) or "none"
    print("== h4 floods the server for 70 s", flush=True)
    run("h4", "python3 /tmp/raw.py h4-eth0 syn 30000 70 >/tmp/attack.log 2>&1 &")
    for second in range(1, 71):
        time.sleep(1)
        if second in (3, 10, 20, 21, 22, 25, 50, 58, 62, 70):
            print(f"      {second:3} s: block rules on the switch: {rules()}", flush=True)
        if second == 20:
            subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "--strict", "del-flows", "s4", re.search(r"priority=100,\S*", dump(net.get("s4")))[0]], check=False)
            print("           the rule is deleted by hand", flush=True)
    time.sleep(65)
    print(f"      after the flood: {rules()}. " + result("attack"), flush=True)


try:
    with open("/tmp/raw.py", "w") as f:
        f.write(RAW_PACKETS)
    for host in net.hosts:  # Containers forward packets by default. Normal computers do not.
        host.cmd("sysctl -qw net.ipv4.ip_forward=0")
    run("h2", "mkdir -p /tmp/synguard-www && python3 -m http.server 8080 --directory /tmp/synguard-www >/dev/null 2>&1 &")
    time.sleep(1)
    for host in ("h1", "h3", "h7"):
        run(host, f"while true; do curl -s -m 2 http://{SERVER}:8080 >/dev/null; sleep 0.5; done &")
    run("h1", "mkdir -p /tmp/other-www && python3 -m http.server 8081 --directory /tmp/other-www >/dev/null 2>&1 &")

    print("h2 is the web server. ok = host reaches it, -- = it does not.\n\n== normal traffic", flush=True)
    time.sleep(8)
    report()
    {"basic": basic, "forged": forged, "misuse": misuse, "hide": hide, "control": control, "evade": evade, "turn": turn, "pairs": pairs, "users": users, "recover": recover,
     "monitor": monitor, "blocks": blocks}[sys.argv[1]]()
finally:
    for host in net.hosts:
        host.cmd("kill %while; pkill -P $$")
    net.stop()
