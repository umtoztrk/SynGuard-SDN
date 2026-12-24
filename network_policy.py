"""What the operator knows about the network: where each switch port leads, and which services are faster than usual.

Without this file the controller has to guess where a packet has entered the network, and it can only judge
addresses that the sender has chosen. The file is described in the README ("Network policy")."""
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re

MAC = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17}


@dataclass(frozen=True)
class Port:
    """Where a switch port leads."""
    # host     one device. Other network card addresses are refused at this port.
    # shared   several devices behind a switch without OpenFlow, an access point or a virtual machine host
    # router   other networks. Everything behind it has the network card address of the router.
    # switch   another switch of this controller. What arrives here has been checked where it entered.
    # unknown  nobody knows. The controller guesses like without a policy.
    kind: str = "unknown"
    cards: int = 1                        # Network cards of a "host" port
    macs: frozenset = frozenset()         # If given, only these network cards may use the port
    new_conversations: int = 300          # Within 10 seconds
    device: str = ""                      # Ports with the same name belong to one device with several network cards
    new_connections: int = 10000          # TCP connection attempts per second

    @property
    def is_entry(self):
        """Packets enter the network here, and nobody else shares the port without being known."""
        return self.kind in ("host", "shared", "router")


@dataclass(frozen=True)
class Service:
    """Traffic that is allowed to be faster than the usual limits, for example a backup or a DNS server."""
    name: str
    address: IPv4Address
    protocol: int
    clients: IPv4Network
    max_packets_per_second: int           # Per client and direction


DEFAULTS = {
    "host": Port("host", new_connections=5000),
    "shared": Port("shared"),
    "router": Port("router", new_conversations=3000, new_connections=20000),
    "switch": Port("switch"),
    "unknown": Port(),
}
NUMBERS = ("cards", "new_conversations", "new_connections")


class PolicyError(ValueError):
    pass


def number(value, name, least, most):
    if type(value) is not int or not least <= value <= most:
        raise PolicyError(f"{name} must be a whole number from {least} to {most}")
    return value


def known_keys(value, allowed, name):
    if not isinstance(value, dict):
        raise PolicyError(f"{name} must be an object")
    wrong = sorted(set(value) - set(allowed))
    if wrong:  # A typing error must not silently switch a protection off
        raise PolicyError(f"{name} has unknown settings: {', '.join(wrong)}")
    return value


def read_port(value, name):
    if isinstance(value, str):
        value = {"type": value}
    known_keys(value, ("type", "macs", "device", *NUMBERS), name)
    if value.get("type") not in DEFAULTS:
        raise PolicyError(f"{name} needs a type: {', '.join(DEFAULTS)}")
    macs = value.get("macs", [])
    if not isinstance(macs, list) or not all(isinstance(mac, str) and MAC.fullmatch(mac.lower()) for mac in macs):
        raise PolicyError(f"macs of {name} must be a list of addresses such as 00:00:00:00:00:01")
    port = DEFAULTS[value["type"]]
    if port.kind not in ("host", "shared") and macs or port.kind != "host" and "cards" in value:
        raise PolicyError(f"{name}: a port of the type {port.kind} cannot be tied to network cards")
    device = value.get("device", "")
    if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9 ._-]{0,40}", device) or device and port.kind != "host":
        raise PolicyError(f"{name}: a device is the name of what is connected to several ports of the type host")
    port = replace(port, device=device, macs=frozenset(mac.lower() for mac in macs), cards=len(macs) or port.cards)
    return replace(port, **{key: number(value[key], f"{key} of {name}", 1, 10 ** 6) for key in NUMBERS if key in value})


def read_service(value, name):
    known_keys(value, ("name", "address", "protocol", "clients", "max_packets_per_second"), name)
    try:
        address, clients = IPv4Address(value["address"]), IPv4Network(value.get("clients", "0.0.0.0/0"))
    except (KeyError, ValueError) as e:
        raise PolicyError(f"{name} needs an IPv4 address, and clients such as 10.0.0.0/24") from e
    if value.get("protocol") not in PROTOCOLS:
        raise PolicyError(f"{name} needs a protocol: {', '.join(PROTOCOLS)}")
    label = value.get("name", name)
    if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", label):
        raise PolicyError(f"The name of {name} may have 40 letters, digits, spaces, dots, dashes or underscores")
    return Service(label, address, PROTOCOLS[value["protocol"]], clients,
                   number(value.get("max_packets_per_second"), f"max_packets_per_second of {name}", 1, 10 ** 9))


@dataclass
class Policy:
    ports: dict = field(default_factory=dict)      # Per switch and port number
    other_ports: Port = DEFAULTS["unknown"]        # Ports that are not listed
    services: list = field(default_factory=list)
    max_rules: int = 10000                         # Forwarding rules per switch
    source: str = None                             # The name of the file, for the dashboard
    content: dict = None                           # What is written in the file, for recordings

    @property
    def knows_ports(self):
        return any(port.kind != "unknown" for port in (self.other_ports, *self.ports.values()))

    def port(self, dpid, number):
        return self.ports.get((dpid, number), self.other_ports)

    def __post_init__(self):
        self.by_address = {}  # Asked for every flow, and there can be thousands
        for service in self.services:
            self.by_address.setdefault((str(service.address), service.protocol), []).append(service)

    def service(self, src_ip, dst_ip, protocol):
        """The service that this traffic belongs to, in either direction."""
        for server, client in ((dst_ip, src_ip), (src_ip, dst_ip)):
            for service in self.by_address.get((server, protocol), ()):
                if IPv4Address(client) in service.clients:
                    return service
        return None


def load_policy(path):
    """Reads the policy file. Every mistake stops the start: a policy that is only partly used would
    look like a protection that does not exist."""
    if not path:
        return Policy()
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise PolicyError(f"The network policy {path} cannot be read: {e}") from e
    return policy_from(data, Path(path).name)


def policy_from(data, source=None):
    """data: the content of a policy file."""
    known_keys(data, ("switches", "other_ports", "services", "max_rules_per_switch"), "The network policy")
    ports = {}
    for switch, its_ports in known_keys(data.get("switches", {}), data.get("switches", {}), "switches").items():
        if not re.fullmatch(r"[0-9]{1,20}", switch):
            raise PolicyError(f"switches: {switch!r} is not the number of a switch (decimal datapath ID)")
        for port, value in known_keys(its_ports, its_ports, f"switch {switch}").items():
            if not re.fullmatch(r"[1-9][0-9]{0,9}", port):
                raise PolicyError(f"switch {switch}: {port!r} is not a port number")
            ports[int(switch), int(port)] = read_port(value, f"switch {switch}, port {port}")
    pinned = [mac for port in ports.values() for mac in port.macs]
    if len(pinned) != len(set(pinned)):
        raise PolicyError("A network card can belong to one port only")
    services = data.get("services", [])
    if not isinstance(services, list) or len(services) > 100:
        raise PolicyError("services must be a list of at most 100 objects")
    return Policy(
        ports=ports,
        other_ports=read_port(data.get("other_ports", "unknown"), "other_ports"),
        services=[read_service(value, f"service {n + 1}") for n, value in enumerate(services)],
        max_rules=number(data.get("max_rules_per_switch", 10000), "max_rules_per_switch", 100, 10 ** 6),
        source=source, content=data)
