"""The networks of the data set as plain data. session.py builds them, plan.py chooses who does what in them, and labels.py looks up
where somebody enters the network. Whoever is behind a shared port or a router is reached through the port of that device."""
from dataclasses import dataclass, field

ROUTER, INSIDE = "r1", "10.0.50."   # The router and the addresses behind it
PLAIN = "b1"                        # A switch without OpenFlow, behind a shared port or the router


@dataclass(frozen=True)
class Host:
    name: str
    ip: str
    switch: int                     # Where its packets enter the network
    port: int
    kind: str = "host"              # What the network policy says about this port


@dataclass(frozen=True)
class Net:
    switches: tuple
    links: tuple                    # Switch, port, switch, port
    hosts: tuple
    has_router: bool = False
    router_port: tuple = None       # Switch and port
    names: dict = field(init=False)

    def __post_init__(self):
        object.__setattr__(self, "names", {host.name: host for host in self.hosts})

    def policy(self):
        """The network policy that an operator would write for this network."""
        ports = {str(switch): {} for switch in self.switches}
        for a, port_a, b, port_b in self.links:
            ports[str(a)][str(port_a)] = ports[str(b)][str(port_b)] = "switch"
        for host in self.hosts:
            ports[str(host.switch)][str(host.port)] = host.kind
        return {"switches": ports, "services": [], "max_rules_per_switch": 10000}


def hosts(*places):
    """places: switch and port of each host, in the order of their numbers."""
    return tuple(Host(f"h{n}", f"10.0.0.{n}", *place) for n, place in enumerate(places, 1))


NETWORKS = {
    # The network of start.sh
    "tree": Net((1, 2, 3, 4, 5, 6, 7), ((1, 1, 2, 3), (1, 2, 5, 3), (2, 1, 3, 3), (2, 2, 4, 3), (5, 1, 6, 3), (5, 2, 7, 3)),
                hosts((3, 1), (3, 2), (4, 1), (4, 2), (6, 1), (6, 2), (7, 1), (7, 2))),
    # Four switches in a row. Behind one port is a switch without OpenFlow with three computers
    "chain": Net((1, 2, 3, 4), ((1, 3, 2, 4), (2, 3, 3, 4), (3, 3, 4, 4)),
                 hosts((1, 1), (1, 2), (2, 1), (3, 1), (3, 2), (4, 1), (4, 2), *[(2, 2, "shared")] * 3)),
    "single": Net((1,), (), hosts(*((1, port) for port in range(1, 9)))),
    # Servers and clients at two switches, and eight users in another network behind a router
    "routed": Net((1, 2, 3), ((1, 1, 2, 4), (1, 2, 3, 4)),
                  (*hosts((2, 1), (2, 2), (2, 3), (3, 1), (3, 2)), *(Host(f"u{n}", f"{INSIDE}{n + 10}", 3, 3, "router") for n in range(1, 9))),
                  True, (3, 3)),
}
# Only for the final test of a model. Nothing of this list may be used for the pilot, for training or for a threshold.
RESERVED = {"networks": ("spine-leaf", "two routers"), "bandwidth": (50, 500), "delay": (5, 40), "loss": (0.5, 2), "tools": ("a third generator",)}
