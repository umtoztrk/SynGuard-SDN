"""Records one session of the data set. Runs in the container of run.sh, as root, with the Python that Mininet belongs to:

    /usr/bin/python3 -m datalab.session <name of the session> <folder>

Starts the controller with its telemetry, builds the network of the plan, lets everybody do what the plan says, and writes down what
really happened. Everything uses time.monotonic() of the same computer, so no clocks have to be compared. The tables of the data set
are made later by build.py."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import threading
import time

from mininet.link import TCLink
from mininet.net import VERSION, Mininet
from mininet.node import Node, OVSBridge, OVSSwitch, RemoteController

from datalab import attacks, diagnostics, plan as plans, versions
from telemetry.shutdown import request_close
from datalab.networks import INSIDE, NETWORKS, PLAIN, ROUTER
import switch_settings

HERE = Path(__file__).resolve().parent.parent
PYTHON = "/usr/bin/python3"
TELEMETRY = "counters,record,features"
LINK_SECONDS, LOAD_SECONDS = 0.2, 1.0        # How often the observer looks at the network cards and at the computer
OUTSIDE = "10.0.0.250"                       # The router in the network of the switches
CARDS = {ROUTER: "00:00:00:00:00:fa", "inside": "00:00:00:00:32:fe"}


def card(name):
    return f"00:00:00:00:{0x32 if name[0] == 'u' else 0:02x}:{int(name[1:]):02x}"


def check_isolation():
    """The attacks must not reach anything outside. The container has no network, and this proves it."""
    cards = {name for name in os.listdir("/sys/class/net") if name not in ("lo", "ovs-system") and not name.startswith(("tunl", "sit", "gre", "erspan", "ip6", "ip_vti", "teql", "bond", "dummy", "ifb"))}
    routes = Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]
    if cards or routes:
        sys.exit(f"This is not the closed lab: network cards {sorted(cards)}, {len(routes)} routes")
    attacks.MARK.touch()


class Dashboard(BaseHTTPRequestHandler):
    """Takes the reports of the controller, so that it works as usual. Keeps nothing."""
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *_):
        pass


class Observer:
    """Counts at the network cards of the computers, without the switches and the controller, and watches the load."""
    def __init__(self, folder, computers, programs, interfaces):
        self.folder, self.computers, self.programs, self.is_done = folder, computers, programs, threading.Event()
        self.threads = [threading.Thread(target=work, daemon=True) for work in (self.links, self.load)]
        self.threads.extend([
            threading.Thread(target=diagnostics.record_clock, args=(folder, self.every(0.25)), daemon=True),
            threading.Thread(target=diagnostics.record_queues, args=(folder, interfaces, self.every(1)), daemon=True),
        ])
        for thread in self.threads:
            thread.start()

    def every(self, seconds):
        due = time.monotonic()
        while not self.is_done.is_set():
            yield time.monotonic()
            due = max(due + seconds, time.monotonic())
            self.is_done.wait(due - time.monotonic())

    def links(self):
        with open(self.folder / "links.csv", "x", encoding="ascii") as file:
            file.write("at,computer,rx_bytes,rx_packets,rx_dropped,tx_bytes,tx_packets,tx_dropped\n")
            for _ in self.every(LINK_SECONDS):
                for name, pid in self.computers.items():
                    try:
                        text, now = Path(f"/proc/{pid}/net/dev").read_text(encoding="ascii"), time.monotonic()
                    except OSError:
                        continue
                    for line in text.splitlines():
                        if f"{name}-eth0:" in line:
                            n = line.split(":")[1].split()
                            file.write(f"{now:.4f},{name},{n[0]},{n[1]},{n[3]},{n[8]},{n[9]},{n[11]}\n")

    def load(self):
        tick = os.sysconf("SC_CLK_TCK")

        def used(pid):
            fields = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
            memory = re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{pid}/status").read_text(encoding="ascii"))
            return (int(fields[11]) + int(fields[12])) / tick, int(memory[1]) / 1024
        with open(self.folder / "load.csv", "x", encoding="ascii") as file:
            file.write("at,cpu_busy,cpu_count,memory_free_mb,load_1m,controller_cpu,controller_mb,worker_cpu,worker_mb,switches_cpu,switches_mb\n")
            for now in self.every(LOAD_SECONDS):
                cpu = [int(value) for value in Path("/proc/stat").read_text(encoding="ascii").split("\n", 1)[0].split()[1:9]]
                free = int(re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(encoding="ascii"))[1]) // 1024
                values = [f"{now:.3f}", (sum(cpu) - cpu[3] - cpu[4]) / tick, os.cpu_count(), free, os.getloadavg()[0]]
                for find in self.programs:
                    try:
                        values += [f"{value:.2f}" for value in used(find())]
                    except (OSError, TypeError, IndexError):
                        values += ["", ""]
                file.write(",".join(map(str, values)) + "\n")
                file.flush()

    def stop(self):
        self.is_done.set()
        for thread in self.threads:
            thread.join(5)


def child_of(process, name):
    """The number of a program that was started by another one."""
    for pid in subprocess.run(["pgrep", "-P", str(process.pid)], capture_output=True, text=True).stdout.split():
        if name in Path(f"/proc/{pid}/cmdline").read_text(encoding="utf-8"):
            return int(pid)
    return None


def shape(conditions, factor=1, is_client=True):
    """What tc does with a link. The queue holds what the link carries in a tenth of a second."""
    bandwidth = min(1000, conditions["bandwidth"] * factor)
    delay, loss = (conditions["delay"], conditions["loss"]) if is_client else (0, 0)
    return {"bw": bandwidth, "delay": f"{delay}ms" if delay else None, "loss": loss or None, "max_queue_size": max(100, round(bandwidth * 1e6 / 8 / 1514 * (0.1 + delay / 1000)))}


def build(plan):
    net, content = NETWORKS[plan["network"]], Mininet(controller=None, link=TCLink)
    content.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
    for number in net.switches:
        content.addSwitch(f"s{number}", cls=OVSSwitch, protocols="OpenFlow13", failMode="secure")
    for a, port_a, b, port_b in net.links:
        content.addLink(f"s{a}", f"s{b}", port1=port_a, port2=port_b, bw=1000, max_queue_size=8000)
    shared = {(host.switch, host.port) for host in net.hosts if host.kind != "host"}
    if shared:
        content.addSwitch(PLAIN, cls=OVSBridge, dpid="b1")
    if net.has_router:
        content.addHost(ROUTER, cls=Node, ip=f"{OUTSIDE}/24", mac=CARDS[ROUTER])
        content.addLink(ROUTER, f"s{net.router_port[0]}", port1=0, port2=net.router_port[1], **shape(plan["conditions"], 10, False))
        content.addLink(ROUTER, PLAIN, port1=1, addr1=CARDS["inside"], bw=1000, max_queue_size=8000)
    elif shared:
        (switch, port), = shared
        content.addLink(PLAIN, f"s{switch}", port2=port, bw=1000, max_queue_size=8000)
    for host in net.hosts:
        content.addHost(host.name, ip=f"{host.ip}/24", mac=card(host.name))
        settings = shape(plan["conditions"], 10, False) if host.name in plan["servers"] else shape(plan["conditions"])
        place = {} if host.kind != "host" else {"port2": host.port}
        content.addLink(host.name, PLAIN if host.kind != "host" else f"s{host.switch}", **place, **settings)
    content.start()
    prepare(content, net, plan)
    return content


def prepare(content, net, plan):
    for host in (*content.hosts, *content.switches):
        for interface in host.intfList():
            if interface.name != "lo":  # Without this, a switch would count packets of 64 KB that no cable has ever carried
                host.cmd(f"ethtool -K {interface.name} tso off gso off gro off lro off sg off 2>/dev/null")
    for host in net.hosts:
        node = content.get(host.name)
        node.cmd("sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.disable_ipv6=1 net.ipv4.icmp_ratelimit=1000")
        if host.kind == "router":
            node.cmd(f"ip route add default via {INSIDE}254")
        elif net.has_router:
            node.cmd(f"ip route add {INSIDE}0/24 via {OUTSIDE}")
    if net.has_router:
        router = content.get(ROUTER)
        router.cmd(f"ip addr add {INSIDE}254/24 dev {ROUTER}-eth1; ip link set {ROUTER}-eth1 up")
        # With another value, which is the default on some computers, the router would drop packets with forged addresses
        router.cmd(f"sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.{ROUTER}-eth0.rp_filter=0 net.ipv4.conf.{ROUTER}-eth1.rp_filter=0")
        router.cmd("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.disable_ipv6=1 net.ipv4.conf.all.send_redirects=0")
        if plan["has_nat"]:
            error = router.cmd(f"iptables -t nat -A POSTROUTING -o {ROUTER}-eth0 -j MASQUERADE").strip()
            assert not error, error


class Session:
    def __init__(self, plan, folder):
        self.plan, self.folder, self.net = plan, folder, NETWORKS[plan["network"]]
        self.running, self.happened, self.begin = [], [], 0.0
        self.content = self.controller = self.observer = None

    def start_controller(self):
        policy = self.folder / "policy.json"
        with policy.open("x", encoding="utf-8") as stream:
            json.dump(self.net.policy(), stream)
        server = ThreadingHTTPServer(("127.0.0.1", 3001), Dashboard)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.controller = subprocess.Popen(
            ["/usr/local/bin/python", "sdn_controller.py"], cwd=HERE, stdin=subprocess.PIPE,
            stdout=open(self.folder / "controller.log", "xb"), stderr=subprocess.STDOUT,
            env=os.environ | {"NETWORK_POLICY": str(policy), "MITIGATION": os.environ.get("MITIGATION", "monitor"), "EVENT_STORE": str(self.folder / "events.db"),
                              "TELEMETRY": os.environ.get("TELEMETRY", TELEMETRY), "TELEMETRY_FOLDER": str(self.folder),
                              "SYNGUARD_DRAIN": "1", "PYTHONUNBUFFERED": "1"})

    def run_in(self, host, *command, **options):
        process = self.content.get(host).popen(list(map(str, command)), cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
        self.running.append((host, command, process))
        return process

    def client(self, job, end):
        net, server = self.net.names, job["server"]
        host, other = (server, job["host"]) if job["settings"].get("from_server") else (job["host"], server)
        from datalab.preflight import client_seed
        content = job | {"address": net[other].ip, "seed": client_seed(self.plan, job)}
        self.run_in(host, PYTHON, HERE / "datalab/traffic.py", "client", self.begin, end, self.folder, json.dumps(content))

    def attack(self, one):
        net = self.net.names
        for name in one["attackers"]:
            host, target = net[name], net[one["target"]]
            content = one | {"host": name, "own": host.ip, "address": target.ip, "card": card(name), "interface": f"{name}-eth0", "seed": f"{self.plan['session']}/{one['id']}/{name}",
                             "next_card": CARDS["inside"] if host.kind == "router" else card(one["target"])}
            if one.get("neighbour"):
                content["neighbour_address"] = net[one["neighbour"]].ip
            record = self.folder / f"attack-{one['id']}-{name}.json"
            if one["tool"] == "raw":
                self.run_in(name, PYTHON, HERE / "datalab/attacks.py", self.begin, json.dumps(content), record)
            else:
                threading.Thread(target=self.hping, args=(content, record), daemon=True).start()

    def hping(self, one, record):
        """hping3 only tells how many packets it has sent in the end. It sends them at the same distance."""
        kind, size = one["kind"], one["size"]
        flags = {"syn": ["-S"], "ack": ["-A"], "rst": ["-R"], "udp": ["--udp"], "icmp": ["--icmp"]}[kind.split("-")[0]]
        source = ["--rand-source"] if kind == "syn-random" else ["-a", one["neighbour_address"]] if kind == "syn-neighbour" else []
        port = [] if one["group"] == "icmp" else ["-p", one["port"]]
        time.sleep(max(0, self.begin + one["start"] - time.monotonic()))
        start = time.monotonic()
        process = self.run_in(one["host"], "timeout", "-s", "INT", one["seconds"], "hping3", "-q", "-n", *flags, *source, *port, "-d", size - (54 if one["group"] == "tcp" else 42),
                              "-i", f"u{max(1, round(1e6 / one['rate']))}", one["address"])
        output = process.communicate()[0].decode(errors="replace")
        sent = re.search(r"(\d+) packets tra", output)
        record.write_text(json.dumps({"attack": one["id"], "host": one["host"], "sent": int(sent[1]) if sent else 0, "from": start, "until": time.monotonic(),
                                      "output": "" if sent else output[-300:]}), encoding="utf-8")

    def cable(self, one, is_up):
        host = self.net.names[one["host"]]
        subprocess.run(["ip", "link", "set", f"s{host.switch}-eth{host.port}", "up" if is_up else "down"], check=True)
        self.happened.append({"at": time.monotonic(), "what": "link up" if is_up else "link down", "host": one["host"]})

    def run(self):
        plan = self.plan
        self.start_controller()
        time.sleep(3)
        self.content = build(plan)
        programs = (lambda: self.controller.pid, lambda: child_of(self.controller, "telemetry.worker"), lambda: int(Path("/var/run/openvswitch/ovs-vswitchd.pid").read_text(encoding="ascii")))
        computers = {host.name: host.pid for host in self.content.hosts}
        self.observer = Observer(self.folder, computers, programs, diagnostics.return_interfaces(self.content, computers))
        if not self.content.waitConnected(timeout=20):
            raise RuntimeError("The switches have not connected to the controller")
        length = float(os.environ.get("SECONDS_OF_SESSION", plan["seconds"]))
        self.begin = time.monotonic() + 9
        end = self.begin + length
        for host in self.net.hosts:
            self.run_in(host.name, PYTHON, HERE / "datalab/traffic.py", "sink", self.begin, end, self.folder, host.name)
        for name in plan["servers"]:
            self.run_in(name, PYTHON, HERE / "datalab/traffic.py", "serve", self.begin, end, self.folder, name)
        while not all((self.folder / f"ready-{name}").exists() for name in plan["servers"]):
            if time.monotonic() > self.begin:
                raise RuntimeError("A server has not started")
            time.sleep(0.1)
        for client in plan["clients"]:  # Everybody finds the servers, as in a network that has been working for a while
            for server in plan["servers"]:
                self.run_in(client, "ping", "-c", "1", "-W", "2", self.net.names[server].ip)
        events = [(job["start"] - 1.5, self.client, (job, end)) for job in plan["jobs"]] + [(one["start"] - 3 * (one["tool"] == "raw"), self.attack, (one,)) for one in plan["attacks"]]
        events += [(one["start"] + (one["seconds"] if is_up else 0), self.cable, (one, is_up)) for one in plan["failures"] for is_up in (False, True)]
        for when, work, what in sorted(events, key=lambda event: event[0]):
            if when < length:
                time.sleep(max(0, self.begin + when - time.monotonic()))
                work(*what)
        time.sleep(max(0, end + 8 - time.monotonic()))

    def stop(self):
        problems = []
        for host, command, process in self.running:
            if process.poll() is None:
                process.terminate()
        for host, command, process in self.running:
            try:
                output = process.communicate(timeout=5)[0] or b""
            except (subprocess.TimeoutExpired, ValueError):
                process.kill()
                problems.append(f"{host}: {' '.join(map(str, command))[:120]} did not end")
                continue
            if process.returncode not in (0, 124, -15) and "hping3" not in command and command[0] != "ping":
                problems.append(f"{host}: {' '.join(map(str, command))[:120]} ended with {process.returncode}: {output[-400:].decode(errors='replace')}")
        if self.observer:
            self.observer.stop()
        if self.controller:
            worker = child_of(self.controller, "telemetry.worker")
            try:
                if not request_close(self.controller, self.folder, os.environ["SYNGUARD_ATTEMPT_ID"]):
                    problems.append("Missing telemetry drain confirmation")
            finally:
                if self.controller.poll() is None:
                    self.controller.terminate()
                self.controller.wait(10)
            deadline = time.monotonic() + 30
            while worker and Path(f"/proc/{worker}").exists() and "zombie" not in Path(f"/proc/{worker}/status").read_text(encoding="ascii") and time.monotonic() < deadline:
                time.sleep(0.1)
        if self.content:
            self.content.stop()
        return problems


def version(*command):
    return subprocess.run(command, capture_output=True, text=True).stdout.strip().split("\n")[0]


def main():
    check_isolation()
    plan, folder = versions.effective_plan(plans.plan_of(sys.argv[1]), os.environ), Path(sys.argv[2])
    if plan["session"].startswith("pf1-"):
        from datalab.preflight import check_environment
        check_environment(os.environ)
    from telemetry.archive_paths import exclusive_json, new_session
    attempt_id = os.environ["SYNGUARD_ATTEMPT_ID"]
    if folder != Path("/attempt/raw"):
        raise ValueError("Use the reserved attempt mount")
    start = json.loads((folder.parent / "audit/start.json").read_text(encoding="utf-8"))
    if start["attempt_id"] != attempt_id or start["session_id"] != plan["session"]:
        raise ValueError("Session reservation mismatch")
    versions.verify(start, plan, NETWORKS[plan["network"]].policy(), source=HERE)
    if (start["mitigation_mode"] != versions.mitigation_mode(os.environ)
            or start["source_commit"] != os.environ.get("COMMIT")
            or start["source_dirty"] != bool(os.environ.get("IS_CHANGED"))):
        raise ValueError("Runtime environment differs from the reservation")
    new_session(folder, attempt_id)
    exclusive_json(folder / "provenance.json", start)
    session, error = Session(plan, folder), ""
    started, monotonic_start = time.time(), time.monotonic()
    try:
        session.run()
    except Exception as e:  # The session is not used, but what there is helps to find the reason
        error = f"{type(e).__name__}: {e}"
        print(error, file=sys.stderr)
    try:
        problems = session.stop()
    except Exception as exc:
        problems = [f"Shutdown failed: {type(exc).__name__}: {exc}"]
    try:  # Before the file is opened: without this, the rest is still worth having
        settings = switch_settings.status()
    except (OSError, subprocess.SubprocessError) as e:
        settings = {"error": f"{type(e).__name__}: {e}"}
    with open(folder / "run.json", "x", encoding="utf-8") as file:
        json.dump({
            "attempt_id": attempt_id, "versions_recorded": versions.validate(start),
            "plan": plan, "begin": session.begin, "started": started, "ended": time.time(), "happened": session.happened, "error": error, "problems": problems,
            "observation_version": 1, "elapsed_monotonic": time.monotonic() - monotonic_start,
            "commit": os.environ.get("COMMIT", ""), "is_changed": os.environ.get("IS_CHANGED", ""), "parallel": int(os.environ.get("PARALLEL", 1)),
            "versions": {"kernel": platform.release(), "python": version("/usr/local/bin/python", "--version"), "python_of_the_lab": platform.python_version(),
                         "open_vswitch": version("ovs-vswitchd", "--version"), "mininet": VERSION, "hping3": version("sh", "-c", "hping3 --version 2>&1"),
                         "os_ken": version("/usr/local/bin/python", "-c", "import importlib.metadata as m; print(m.version('os-ken'))")},
            "switch_settings": settings,
            "computer": {"processors": os.cpu_count(), "memory_mb": os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") >> 20}}, file, indent=1)
    sys.exit(1 if error or problems else 0)


if __name__ == "__main__":
    main()
