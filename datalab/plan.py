"""Decides what happens in a session: network, conditions, honest traffic, attacks and failures. The same name always gives the same
plan, so every session can be recorded again. Nothing here knows the detection or the features.

    python -m datalab.plan pilot            prints the sessions of the pilot (names: only their names)
    python -m datalab.plan tree-mixed-103   prints one plan as JSON
"""
import json
import math
import random
import sys

from datalab.networks import NETWORKS, RESERVED

PLAN_VERSION = 1
SECONDS, CALM_SECONDS = 300, 60     # Of a session, and at its start and end without an attack
BANDWIDTHS, DELAYS, LOSSES = (10, 100, 1000), (0, 1, 10), (0, 0.1, 1)   # Mbit/s, ms in each direction, % in each direction
MIXES = ("calm", "single", "mixed")
TOOLS = ("hping3", "raw")           # raw: attacks.py

# Packets per second of each kind of attack, from document 08 of stage 3A. The rate is chosen on a logarithmic scale.
ATTACKS = {
    "syn": (50, 40000), "syn-random": (500, 20000), "syn-neighbour": (500, 40000), "udp-small": (500, 40000), "udp-large": (500, 20000),
    "icmp": (500, 40000), "ack": (500, 40000), "rst": (500, 40000), "pulse": (5000, 40000), "ramp": (2000, 10000), "rotate": (1000, 20000),
    "distributed": (5000, 40000), "hidden": (1000, 15000)}
GROUPS = {"syn": "tcp", "syn-random": "tcp", "syn-neighbour": "tcp", "udp-small": "udp", "udp-large": "udp", "icmp": "icmp", "ack": "tcp", "rst": "tcp",
          "ramp": "tcp", "rotate": "tcp", "distributed": "tcp", "hidden": "tcp", "pulse": "udp"}
HPING_CAN = ("syn", "syn-random", "syn-neighbour", "udp-small", "udp-large", "icmp", "ack", "rst")

# How often a client does what. All of it is honest.
PROFILES = {"web": 6, "download": 2, "upload": 2, "dns": 3, "resolver": 1, "stream": 2, "segments": 2, "voice": 2, "cache": 2, "ping": 1, "syslog": 1}


def between(rng, low, high):
    """On a logarithmic scale, because 100 and 200 differ as much as 10,000 and 20,000."""
    return math.exp(rng.uniform(math.log(low), math.log(high)))


def most_packets(bandwidth, size):
    """What a link can carry, per second. size: of the whole frame, with its Ethernet header, as Open vSwitch counts it."""
    return bandwidth * 1e6 / 8 / size


def job(rng, profile, host, server, conditions, is_reachable):
    """One thing that a client does during the whole session. Bandwidths are in Mbit/s and stay below what the link can carry.
    is_reachable: False behind address translation, where nobody can start sending to the client."""
    share = conditions["bandwidth"]
    settings = {
        "web": lambda: {"think": round(between(rng, 0.4, 4), 2), "objects": rng.randint(2, 15), "size": round(between(rng, 3000, 40000)), "keep_alive": rng.random() < 0.6},
        "download": lambda: {"size": round(min(share * 1e6 / 8 * between(rng, 1, 6), 30e6)), "pause": round(between(rng, 1, 15), 1)},
        "upload": lambda: {"size": round(min(share * 1e6 / 8 * between(rng, 0.5, 4), 20e6)), "pause": round(between(rng, 1, 15), 1)},
        "dns": lambda: {"rate": round(between(rng, 1, 40), 1), "size": rng.randint(28, 60)},
        "resolver": lambda: {"rate": round(between(rng, 200, 2000)), "size": rng.randint(28, 60)},
        "stream": lambda: {"bitrate": round(min(between(rng, 0.5, 8), 0.3 * share), 2), "size": rng.randint(900, 1400), "fps": rng.choice((25, 30, 60)), "from_server": rng.random() < 0.7 and is_reachable},
        "segments": lambda: {"bitrate": round(min(between(rng, 0.8, 6), 0.3 * share), 2), "every": rng.choice((2, 4, 6))},
        "voice": lambda: {"calls": rng.randint(1, 4), "size": rng.choice((60, 120, 160, 200))},
        "cache": lambda: {"rate": round(min(between(rng, 500, 8000), 0.25 * most_packets(share, 120))), "size": rng.randint(20, 60), "answer": rng.randint(20, 200), "connections": rng.randint(1, 6)},
        "ping": lambda: {"every": rng.choice((0.2, 0.5, 1)), "size": rng.choice((56, 56, 120, 1000))},
        "syslog": lambda: {"rate": round(between(rng, 0.5, 100), 1), "size": rng.randint(60, 400)},
    }[profile]()
    return {"host": host, "profile": profile, "server": server, "start": round(rng.uniform(0, 8), 1), "seconds": None, "settings": settings}


def honest(rng, net, servers, clients, conditions, has_crowd, has_nat):
    jobs = []
    for client in clients:
        for profile in rng.sample(list(PROFILES), k=rng.choice((1, 2, 2, 3)), counts=PROFILES.values()):
            if not any(other["host"] == client and other["profile"] == profile for other in jobs):
                jobs.append(job(rng, profile, client, rng.choice(servers), conditions, not (has_nat and net.names[client].kind == "router")))
    if has_crowd:  # Suddenly everybody wants the same: the honest traffic that looks most like an attack
        begin, seconds, server = round(rng.uniform(20, SECONDS - 100), 1), round(rng.uniform(20, 45), 1), rng.choice(servers)
        for client in clients:
            jobs.append({"host": client, "profile": "crowd", "server": server, "start": round(begin + rng.uniform(0, 3), 1), "seconds": seconds,
                         "settings": {"users": rng.randint(4, 20), "think": round(between(rng, 0.1, 0.8), 2), "size": round(between(rng, 1000, 12000))}})
    if rng.random() < 0.5:  # As fast as the link allows
        client = rng.choice(clients)
        jobs.append({"host": client, "profile": "backup", "server": rng.choice(servers), "start": round(rng.uniform(15, SECONDS - 80), 1), "seconds": round(rng.uniform(15, 40), 1), "settings": {}})
    return [{"id": f"c{n}", **content} for n, content in enumerate(jobs, 1)]


def attack(rng, kind, net, servers, clients, conditions, has_nat, start, seconds):
    if kind == "syn-random" and has_nat:  # The router would give all of them its own address
        clients = [name for name in clients if net.names[name].kind != "router"]
    count = min(rng.randint(3, 5), len(clients)) if kind == "distributed" else 1
    attackers = rng.sample(clients, count)
    target = rng.choice(servers)
    group = GROUPS[kind]
    tool = rng.choice(TOOLS) if kind in HPING_CAN else "raw"
    size = {"udp-small": rng.randint(46, 120), "udp-large": rng.randint(400, 1400), "icmp": rng.choice((74, 98, 200)), "pulse": rng.randint(46, 200)}.get(kind, rng.choice((58, 62, 66, 74, 74, 74) if kind not in ("ack", "rst", "hidden") else (54, 66, 66, 66)))
    if tool == "hping3" and group == "tcp":
        size = 54  # It cannot send TCP options
    wanted = between(rng, *ATTACKS[kind]) / count
    # The link of the attacker cannot carry more, and a computer that sends more would only measure its own link
    rate = max(20, round(min(wanted, 0.6 * most_packets(conditions["bandwidth"], size))))
    port = {"tcp": rng.choice((80, 80, 81)), "udp": rng.choice((53, 5005, 9)), "icmp": 0}[group]
    result = {"kind": kind, "tool": tool, "group": group, "attackers": attackers, "target": target, "port": port, "start": start, "seconds": seconds,
              "rate": rate, "wanted_rate": round(wanted), "size": size}
    if kind == "syn-neighbour":  # Somebody else who is not involved
        others = [name for name in clients if name not in attackers and net.names[name].kind == net.names[attackers[0]].kind]
        result["neighbour"] = rng.choice(others or [name for name in clients if name not in attackers])
    if kind == "pulse":
        result |= {"on": round(rng.uniform(0.3, 2), 2), "off": round(rng.uniform(1, 8), 2)}
    if kind == "ramp":
        result["from_rate"] = 50
    if kind == "rotate":
        result["every"] = round(rng.uniform(0.5, 2), 2)
    return result


def make(name, network, mix, seed, conditions=None, kinds=None, has_nat=None):
    """conditions, kinds, has_nat: chosen by hand, so that a small number of sessions covers everything."""
    rng, net = random.Random(f"{PLAN_VERSION}/{name}/{network}/{mix}/{seed}"), NETWORKS[network]
    conditions = conditions or {"bandwidth": rng.choice(BANDWIDTHS), "delay": rng.choice(DELAYS), "loss": rng.choice(LOSSES)}
    assert conditions["bandwidth"] in BANDWIDTHS and conditions["delay"] in DELAYS and conditions["loss"] in LOSSES
    drawn = net.has_router and rng.random() < 0.6
    has_nat = drawn if has_nat is None else has_nat
    alone = [host.name for host in net.hosts if host.kind == "host"]
    servers = sorted(rng.sample(alone[:3] if net.has_router else alone, 2))
    clients = [host.name for host in net.hosts if host.name not in servers]
    attacks, at = [], None
    if mix == "single":
        kind = (kinds or [rng.choice(list(ATTACKS))])[0]
        attacks.append(attack(rng, kind, net, servers, clients, conditions, has_nat, round(rng.uniform(CALM_SECONDS, 120), 1), round(rng.uniform(60, 110), 1)))
    elif mix == "mixed":
        kinds = kinds or rng.sample(list(ATTACKS), 4)
        slot = (SECONDS - 2 * CALM_SECONDS) / len(kinds)
        for n, kind in enumerate(kinds):
            seconds = round(rng.uniform(0.5, 0.7) * slot, 1)
            at = round(CALM_SECONDS + n * slot + rng.uniform(0, 0.9 * (slot - seconds)), 1)
            attacks.append(attack(rng, kind, net, servers, clients, conditions, has_nat, at, seconds))
    failures = []
    if rng.random() < 0.5:  # Somebody trips over a cable, or walks to another room
        attackers = {attacker for one in attacks for attacker in one["attackers"]}
        failures.append({"kind": "link", "host": rng.choice([c for c in clients if c not in attackers and net.names[c].kind == "host"] or servers),
                         "start": round(rng.uniform(15, SECONDS - 30), 1), "seconds": round(rng.uniform(2, 8), 1)})
    jobs = honest(rng, net, servers, clients, conditions, mix == "calm" or rng.random() < 0.3, has_nat)
    for one in attacks:
        if one["kind"] == "hidden":  # Behind the packets of a fast download of the same computer
            jobs.append({"id": f"c{len(jobs) + 1}", "host": one["attackers"][0], "profile": "download", "server": one["target"], "start": max(0, one["start"] - 5),
                         "seconds": one["seconds"] + 10, "settings": {"size": round(conditions["bandwidth"] * 1e6 / 8 * 5), "pause": 0.1}})
    return {"plan_version": PLAN_VERSION, "session": name, "scenario": f"{network}/{mix}", "seed": seed, "network": network, "mix": mix, "seconds": SECONDS,
            "conditions": conditions, "has_nat": has_nat, "servers": servers, "clients": clients, "jobs": jobs,
            "attacks": [{"id": f"a{n}", **content} for n, content in enumerate(attacks, 1)], "failures": failures}


def conditions_of(bandwidth, delay, loss):
    return {"bandwidth": bandwidth, "delay": delay, "loss": loss}


# Four networks, three mixes. Every bandwidth, delay and loss occurs four times, and every kind of attack at least once.
PILOT = (
    ("tree", "calm", 101, conditions_of(100, 0, 0), None), ("tree", "single", 102, conditions_of(1000, 1, 0.1), ["syn"]),
    ("tree", "mixed", 103, conditions_of(10, 10, 1), ["udp-small", "syn-neighbour", "pulse", "ack"]),
    ("chain", "calm", 104, conditions_of(1000, 10, 0.1), None), ("chain", "single", 105, conditions_of(100, 1, 1), ["pulse"]),
    ("chain", "mixed", 106, conditions_of(100, 0, 0), ["distributed", "udp-large", "rotate", "syn"]),
    ("single", "calm", 107, conditions_of(10, 1, 1), None), ("single", "single", 108, conditions_of(1000, 0, 0), ["distributed"]),
    ("single", "mixed", 109, conditions_of(100, 10, 0.1), ["icmp", "hidden", "rst", "ramp"]),
    ("routed", "calm", 110, conditions_of(1000, 0, 0.1), None), ("routed", "single", 111, conditions_of(10, 10, 0), ["syn-random"]),
    ("routed", "mixed", 112, conditions_of(10, 1, 1), ["syn", "udp-small", "rotate", "pulse"]),
)


# Random senders behind this router stay visible. Address translation is part of the two other sessions with a router.
WITH_NAT = {110: True, 111: False, 112: True}


def pilot():
    return {f"{network}-{mix}-{seed}": make(f"{network}-{mix}-{seed}", network, mix, seed, conditions, kinds, WITH_NAT.get(seed)) for network, mix, seed, conditions, kinds in PILOT}


def plan_of(name):
    """The plan of a session of the pilot, or of any other name such as chain-mixed-7."""
    if name.startswith("pf1-"):
        from datalab.preflight import ordinary_session
        return ordinary_session(name)
    plans = pilot()
    if name in plans:
        return plans[name]
    network, mix, seed = name.rsplit("-", 2)
    if mix not in MIXES or network in RESERVED["networks"]:
        raise ValueError(f"No session of this kind: {name}")
    return make(name, network, mix, int(seed))


def main():
    if sys.argv[1:] == ["names"]:
        print(*pilot())
    elif sys.argv[1:] == ["pilot"]:
        for name, plan in pilot().items():
            print(f"{name:20} {plan['conditions']}  attacks: {', '.join(one['kind'] for one in plan['attacks']) or '-'}  honest: {', '.join(sorted({one['profile'] for one in plan['jobs']}))}")
    else:
        print(json.dumps(plan_of(sys.argv[1]), indent=1))


if __name__ == "__main__":
    main()
