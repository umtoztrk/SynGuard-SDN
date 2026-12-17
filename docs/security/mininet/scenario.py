"""Normal users, a slow client, an attacker and an attacker with a forged address.

Uses the topology of start.sh (tree, depth 3, fanout 2) and the tools of the traffic scripts.
Run it through run.sh.
"""
import re
import subprocess
import time
from functools import partial

from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topolib import TreeTopo

SERVER = "10.0.0.2"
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
    rules = re.findall(r"priority=100,ip,nw_src=([\d.]+)(?:,nw_dst=([\d.]+))?", flows)
    short = lambda ip: ip.replace("10.0.0.", "h")
    return sorted({f"{short(src)}->{short(dst) if dst else 'everyone'}" for src, dst in rules})


def report(hosts=("h1", "h3", "h5", "h8", "h4")):
    status = "  ".join(f"{h}:{reaches_server(h)}" for h in hosts)
    print(f"{time.time() - start:5.0f}s  {status}  blocked: {', '.join(blocked()) or '-'}", flush=True)


try:
    run("h2", "cd /tmp && python3 -m http.server 8080 >/dev/null 2>&1 &")
    time.sleep(1)
    for host in ("h1", "h3", "h7"):
        run(host, f"while true; do curl -s -m 2 http://{SERVER}:8080 >/dev/null; sleep 0.5; done &")

    print("h2 is the web server. ok = host reaches it, -- = it does not.\n\n== normal traffic", flush=True)
    time.sleep(8)
    report()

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
finally:
    for host in net.hosts:
        host.cmd("kill %while; pkill -P $$")
    net.stop()
