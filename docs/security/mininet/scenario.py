"""Three scenarios with normal users and attackers:

basic   a slow client, a SYN flood, and a flood with the forged address of another host
forged  floods from random IP addresses, with content in the packets, and from random MAC addresses
misuse  attackers use the addresses of the server to have it blocked or to hide, and share one flood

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
RAW_PACKETS = '''
import os, socket, struct, sys, time
card, steal = sys.argv[1], sys.argv[2] == "steal"
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((card, 0))
def checksum(data):
    total = sum(struct.unpack("!10H", data)); total = (total >> 16) + (total & 0xffff)
    return ~(total + (total >> 16)) & 0xffff
tcp = struct.pack("!HHIIBBHHH", 1234, 8080, 1, 0, 80, 2, 512, 0, 0)
def send(target, sender):
    ip = struct.pack("!BBHHHBBH", 69, 0, 40, 1, 0, 64, 6, 0) + bytes([10]) + os.urandom(3) + bytes([10, 0, 0, target])
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    s.send(bytes([0, 0, 0, 0, 0, target]) + sender + struct.pack("!H", 0x0800) + ip + tcp)
end = time.time() + (40 if steal else 20)
while time.time() < end:
    if steal:
        for _ in range(15): send(3, bytes([0, 0, 0, 0, 0, 2])); time.sleep(0.02)
        time.sleep(10)
    else:
        send(2, bytes([2]) + os.urandom(5))
'''
net = Mininet(
    topo=TreeTopo(depth=3, fanout=2),
    controller=lambda name: RemoteController(name, ip="127.0.0.1", port=6653),
    switch=partial(OVSSwitch, protocols="OpenFlow13"),
    autoSetMacs=True,
)
net.start()
net.waitConnected(timeout=15)
start = time.time()


def run(host, command):
    return net.get(host).cmd(command)


def reaches_server(host):
    code = run(host, f"curl -s -o /dev/null -m 2 -w '%{{http_code}}' http://{SERVER}:8080").strip()[-3:]
    return "ok" if code == "200" else "--"


def blocked():
    flows = "".join(
        subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", s.name], capture_output=True, text=True).stdout
        for s in net.switches
    )
    names = set()
    # 100: one conversation, 5: the forged addresses of one host
    for rule in re.findall(r"priority=(?:100|5),ip(\S*)", flows):
        part = dict(re.findall(r"(in_port|dl_src|nw_src|nw_dst)=([\w.:]+)", rule))
        # Mininet numbers the network cards like the hosts, so h4 has 00:00:00:00:00:04
        sender = f"h{int(part['dl_src'][-2:], 16)}" if "dl_src" in part else None
        if "in_port" in part:  # Newer versions block a forger on its port only, and not the owner of the address
            names.add(f"new addresses with the MAC of {sender} on one port")
            continue
        address = part.get("nw_src", "").replace("10.0.0.", "h") or None
        name = f"{sender} as {address}" if sender and address and sender != address else address or sender
        names.add(f"{name}->{part['nw_dst'].replace('10.0.0.', 'h') if 'nw_dst' in part else 'everyone'}")
    return sorted(names), len(re.findall(r"priority=10?,", flows)) // len(net.switches)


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


try:
    with open("/tmp/raw.py", "w") as f:
        f.write(RAW_PACKETS)
    run("h2", "mkdir -p /tmp/synguard-www && python3 -m http.server 8080 --directory /tmp/synguard-www >/dev/null 2>&1 &")
    time.sleep(1)
    for host in ("h1", "h3", "h7"):
        run(host, f"while true; do curl -s -m 2 http://{SERVER}:8080 >/dev/null; sleep 0.5; done &")

    print("h2 is the web server. ok = host reaches it, -- = it does not.\n\n== normal traffic", flush=True)
    time.sleep(8)
    report()
    {"basic": basic, "forged": forged, "misuse": misuse}[sys.argv[1]]()
finally:
    for host in net.hosts:
        host.cmd("kill %while; pkill -P $$")
    net.stop()
