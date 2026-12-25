"""The features and the columns of the data set, with everything that somebody has to know to calculate them again.

FEATURE_VERSION changes with every change of a definition or a setting. A test compares fingerprint() with the known one of this
version, so nobody can change a feature silently. A model is only valid for the version that it was trained with.

    python -m telemetry.schema        prints the dictionary of all columns as Markdown
"""
from dataclasses import asdict, dataclass
import hashlib
import json
import math

from control_channel import SMALL_PACKET_BYTES

FEATURE_VERSION = "1.2.1"
RECORDING_VERSION = 1


@dataclass(frozen=True)
class Settings:
    """Everything that changes the value of a feature. Times are in seconds."""
    small_packet_bytes: int = SMALL_PACKET_BYTES
    least_frame_bytes: int = 60       # Network cards fill shorter frames up. Virtual ones do not, and a model would learn that
    fast_seconds: float = 3           # Moving averages of the rate: after this time, 63 % of a change has arrived
    slow_seconds: float = 30
    usual_seconds: float = 120
    excess_factor: float = 1.5        # What is above this many times the usual rate adds up
    pulse_seconds: float = 10
    most_answered: float = 2          # Whoever gets more than this many packets for each own one is certainly answered
    warm_seconds: float = 30          # Before a switch has been measured for so long, the past is not known well enough
    refusals_seconds: float = 3       # Refusals that another switch has counted longer ago than this are unknown
    home_seconds: float = 60          # An address that was silent for so long can appear at another port
    untracked_seconds: float = 3      # Packets without a rule are summed up over this time, because ports and rules are read at different moments
    counter_lag_seconds: float = 0.25 # Rules of Open vSwitch are 0 to 0.5 s behind its ports
    longest_interval: float = 2.5     # Between two answers of the rules, so one may be missing. In a longer time nobody knows when the packets were counted
    port_seconds: float = 3           # An older reading of the ports says nothing about now
    forget_seconds: float = 600
    most_windows: int = 20000


SETTINGS = Settings()


@dataclass(frozen=True)
class Feature:
    """The definition of one feature. log: a model gets log(1 + value), because the value can grow over many decades."""
    name: str
    formula: str
    unit: str
    source: str
    period: str
    valid: str
    missing: str
    minimum: float
    maximum: float
    cost: str
    limits: str
    log: bool = False
    group: str = "S1"


NOW = "since the last answer of the switch, usually 1 s"
ALWAYS = "in every window"
NEVER = "never missing: a window only exists if packets were counted"
COUNTERS = "packet and byte counters of the conversation rules (OFPFlowStats)"

FEATURES = (
    Feature("rate", "R = sum of r_i, for a new rule its packets / interval", "packets/s", COUNTERS, NOW, ALWAYS, NEVER, 0, math.inf, "one pass over the rules, no message",
            "Open vSwitch collects its counters every 0.5 s, so they are up to half a second old. A steady stream is measured within 2 %, but a part of a burst can appear in the next window.", True),
    Feature("mean_size", "sum of r_i * max(60, s_i) / R", "bytes per packet", COUNTERS, NOW, ALWAYS, NEVER, 60, 65535, "same pass",
            "On the wire, with the Ethernet header. Only comparable if the network cards do not merge packets (GRO, TSO)."),
    Feature("small_share", "sum of r_i with s_i < 128 / R", "share", COUNTERS, NOW, ALWAYS, NEVER, 0, 1, "same pass",
            "Uses the average size of each conversation, not of each packet. A conversation of small and large packets counts as one of both."),
    Feature("flows", "N = number of conversations with packets", "conversations", COUNTERS, NOW, ALWAYS, NEVER, 1, 10000, "same pass",
            "All connections between two computers with the same protocol are one conversation, because the rules do not contain TCP or UDP ports.", True),
    Feature("new_flows", "conversations whose rule did not exist in the last answer / interval", "conversations/s", "existence of the rules", NOW,
            "if this switch has been measured before", "0 in the first answer", 0, math.inf, "one set per switch",
            "A rule lives for 30 s after its last packet, so somebody who comes back earlier is not new.", True),
    Feature("senders", "number of different source IP addresses", "addresses", COUNTERS, NOW, ALWAYS, NEVER, 1, 10000, "one set per window",
            "Behind address translation (NAT), all users have one address.", True),
    Feature("answered_share", "min(2, packets/s from the target back to these senders / R)", "packets per packet", COUNTERS + " of the other direction, same answer",
            NOW, ALWAYS, NEVER, 0, 2, "one search per conversation",
            "0 is normal for streams that nobody answers, such as video over UDP. Only what goes back to the same network card counts."),
    Feature("syn_share", "min(1, SYN/s of the port / (TCP packets/s of the port + packets/s without a rule of their own))", "share", "counter rules for TCP flags at the entry port (extension of Open vSwitch)", NOW,
            "TCP, if the switch supports matching of TCP flags", "0 for other protocols, NaN if the switch cannot count flags", 0, 1, "two rules per port",
            "For the whole port. Two targets behind the same port get the same value."),
    Feature("refused_share", "min(1, RST/s from the port of the target / TCP packets/s to this port), both from the switch of the target", "share",
            "counter rules for TCP flags at the port of the target", "the last answer of the switch of the target, at most 3 s old",
            "TCP, if the target has a known port", "0 for other protocols, and if the target has never sent anything; NaN if nobody counts there or the value is too old",
            0, 1, "one division per port", "For everybody who sends to this port, also for honest clients of a target under attack."),
    Feature("acceleration", "mean of R over 3 s / mean of R over 30 s (exponential, both start at 0)", "ratio", "history of rate", "30 s",
            "after 30 s of measuring", "column is_warm is false before", 0, 10, "three numbers per window", "Every start of traffic looks the same, whether honest or not: about 8.6 in the first second."),
    Feature("excess", "E = max(0, E + (R - 1.5 * U) * dt), U = mean of R over 120 s before this answer", "packets", "history of rate", "about 2 min",
            "after 30 s of measuring", "column is_warm is false before", 0, math.inf, "two numbers per window",
            "Also rises for about a minute after the start of a steady honest stream.", True),
    Feature("pulse_share", "share of the last 10 s in which R was above half of its highest value in this time", "share", "history of rate", "10 s",
            "after 10 s of measuring", "column is_warm is false before", 0, 1, "at most 12 numbers per window", "Pulses shorter than the interval between two answers look longer and slower than they are."),
    # Candidates. They are calculated from the same recordings, but are not part of the proposed input of a model.
    Feature("target_share", "R / packets/s of the port to all targets", "share", COUNTERS, NOW, ALWAYS, NEVER, 0, 1, "one division", "1 for a client with one server.", group="S2"),
    Feature("targets", "number of different targets of the port", "addresses", COUNTERS, NOW, ALWAYS, NEVER, 1, 10000, "one set per port", "The same for all windows of a port.", True, "S2"),
    Feature("sender_entropy", "-sum of p * log2(p), p = share of each source address in R", "bits", COUNTERS, NOW, ALWAYS, NEVER, 0, 14, "one logarithm per sender",
            "0 behind address translation.", group="S2"),
    Feature("completed_share", "min(1, FIN/s of the port / SYN/s of the port)", "share", "extra counter rule for FIN at the entry port", NOW, "TCP with connection attempts, only with the extra counters",
            "NaN without the extra counters or without attempts", 0, 1, "two rules per port", "For the whole port. Attempts and ends can be in different answers.", group="S2"),
    Feature("unmeasured_share", "packets/s of the port that the switch forwards without a rule for the conversation / all packets/s of the port", "share",
            "counter of the rule that takes over in monitor mode", NOW, "only in monitor mode", "0 otherwise", 0, 1, "no cost", "Above 0 only after more than 300 new conversations in 10 s.", group="S2"),
    # Since 1.2.0. For the whole port, and added to the first twelve, which have not changed
    Feature("untracked_rate", "L + min(M, D * M / sum of M of all ports), L = packets/s of the port in the rule that takes over, M = max(0, packets/s of the port - in rules for conversations - L), D = packets/s of the default rule of the switch",
            "packets/s", "counters of the ports (OFPPortStats), of the default rule and of the rules of the port", "3 s, up to the last reading of the ports, so about 1 s behind the other features",
            "with the extra counters, two readings of the ports after the start",
            "NaN without them, if the last one is older than 3 s or falls into more than 2.5 s without an answer, and for all ports of a switch if packets of the default rule may belong to a port that is not counted", 0, math.inf, "one more request per switch and second",
            "For the whole port: honest windows of a port under such a flood have the same value. The target of the packets is unknown. If several ports have gaps at the same time, their shares are estimates.", True, "PORT"),
)
S1 = tuple(feature.name for feature in FEATURES if feature.group == "S1")
S2 = tuple(feature.name for feature in FEATURES if feature.group == "S2")
PORT = tuple(feature.name for feature in FEATURES if feature.group == "PORT")
S1_PORT = S1 + PORT  # The set that is proposed since 1.2.0. S1 stays as it was, so both can be compared
LOG = frozenset(feature.name for feature in FEATURES if feature.log)

KEY, INPUT, CANDIDATE, AUDIT, LABEL = "key", "input", "candidate", "audit", "label"


@dataclass(frozen=True)
class Column:
    """role: only "input" may be given to a model. "candidate" may be compared in an experiment. "key" and "audit" would let a model
    learn the lab by heart, and "label" is the answer."""
    name: str
    type: str
    role: str
    meaning: str


WINDOW_COLUMNS = (
    Column("switch", "int64", KEY, "Number of the switch (datapath ID)"),
    Column("port", "int32", KEY, "Port where the packets enter the network"),
    Column("target", "string", KEY, "IP address that they are sent to, * for a rule that stands for many addresses"),
    Column("group", "string", KEY, "Kind of protocol: tcp, udp, icmp, other or any"),
    Column("received", "float64", KEY, "When the answer of the switch was there, in seconds of the clock of the lab"),
    *(Column(feature.name, "float64", INPUT if feature.group == "S1" else CANDIDATE, feature.formula) for feature in FEATURES),
    Column("port_kind", "string", AUDIT, "What the network policy says about the port: host, shared, router or unknown"),
    Column("interval", "float64", AUDIT, "Seconds since the last answer of this switch"),
    Column("delay", "float64", AUDIT, "Seconds between the question and the answer"),
    Column("history", "float64", AUDIT, "Seconds since the switch is measured"),
    Column("is_warm", "bool", AUDIT, "The history is long enough for the features over time"),
    Column("unmeasured_elsewhere", "float64", AUDIT, "Packets/s of the other ports of this switch without a rule of their own. Answers can be among them, so answered_share can be too low"),
    Column("back_rate", "float64", AUDIT, "Packets/s from the target back to the senders"),
    Column("port_tcp_rate", "float64", AUDIT, "TCP packets/s of the port, in all windows"),
    Column("syn_rate", "float64", AUDIT, "Connection attempts per second of the port, NaN if not counted"),
    Column("own_rst_rate", "float64", AUDIT, "Refusals per second that the port itself sends, NaN if not counted"),
)
LABEL_COLUMNS = (
    Column("session", "string", KEY, "Name of the session. All rows of a session belong to the same part of a split"),
    Column("offset", "float64", KEY, "Seconds since the start of the session"),
    Column("label", "string", LABEL, "benign, attack, answer (caused by an attack, not an attack itself) or uncertain"),
    Column("attack", "string", LABEL, "Number of the attack in labels.csv, empty if none"),
    Column("attack_kind", "string", LABEL, "Kind of the attack, empty if none"),
    Column("attack_share", "float64", LABEL, "Estimated share of the packets of the window that the tool of the attacker has sent, from its own record. Not exact for one second, because counters are late. Without the refusals (RST) that the system of the attacker sends, and 1 where no honest client has a job. NaN if unknown"),
    Column("why", "string", LABEL, "Why the row got this label"),
)


def model_input(row, names=S1):
    """The values of a window as a model gets them, in a fixed order. row: anything with the names of the columns."""
    return [math.log1p(row[name]) if name in LOG else float(row[name]) for name in names]


def fingerprint():
    """Changes with every definition and setting, but not with the remarks about them."""
    content = [asdict(SETTINGS), [{name: value for name, value in asdict(feature).items() if name not in ("cost", "limits")} for feature in FEATURES]]
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()[:16]


def markdown():
    lines = [f"Feature version {FEATURE_VERSION}, fingerprint {fingerprint()}", "", "| Column | Type | Role | Meaning |", "| --- | --- | --- | --- |"]
    lines += [f"| `{c.name}` | {c.type} | {c.role} | {c.meaning} |" for c in (*WINDOW_COLUMNS, *LABEL_COLUMNS)]
    lines += ["", "| Feature | Unit | Minimum | Maximum | Valid | If missing | Limits |", "| --- | --- | ---: | ---: | --- | --- | --- |"]
    lines += [f"| `{f.name}` | {f.unit} | {f.minimum:g} | {f.maximum:g} | {f.valid} | {f.missing} | {f.limits} |" for f in FEATURES]
    return "\n".join(lines)


if __name__ == "__main__":
    print(markdown())
