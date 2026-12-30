"""The numbers that decide what counts as an attack, and small helpers that every part of the controller needs."""
from control_channel import MAX_NORMAL_PKTS_PER_S
from network_policy import Port

AI_URL = "http://127.0.0.1:8000"


# A closed terminal or a full disk must not end a thread of the controller.
def say(text):
    try:
        print(text)
    except (OSError, ValueError):
        pass


def is_group_address(mac):
    """True for broadcast and multicast addresses. Only a receiver can have one."""
    return int(mac[:2], 16) & 1 == 1


# How long an attack stays blocked. Source addresses can be forged, so a permanent rule
# would let an attacker cut off an innocent host for good. If the attack is still running
# when the rule ends, it is detected and blocked again.
BLOCK_SECONDS = 60

# If an attacker forges the address of another host, the server answers that host, and the host
# rejects every answer. Both look like an attack, but they end by themselves when the flood itself
# is blocked. Such an echo is let through for this time, if the flood was at least half as fast and
# comes from another port. Only a few floods within BLOCK_SECONDS are accepted as an excuse. After that
# each one costs a short block, for innocent hosts as well.
ECHO_SECONDS = 2.5
ECHO_FACTOR = 2
MAX_ECHO_CAUSES = 5
ECHO_BLOCK_SECONDS = 5
# The switch counts a flood that has just started a moment later than its echoes. So for one measurement,
# the packets that wait for its rule are an excuse too, although nobody knows yet how fast it is.
ARRIVING_SECONDS = 1

# The counters show the packets from before a block for one more measurement
BLOCK_TAKES_EFFECT_SECONDS = 2

# Ask a switch again if its counters did not arrive, or stopped arriving, within this time.
STATS_TIMEOUT_SECONDS = 10
EVALUATING = float("inf")  # The counters have arrived, so there is nothing to wait for

# A rule that is older than this in the first answer of a switch was installed for an earlier run of the controller
OLD_RULE_SECONDS = 3

# After an unexpected error, a thread waits for this long. Otherwise one that comes back at once would keep everybody busy.
ERROR_PAUSE_SECONDS = 0.5

# A rule and the question for the counters can leave in another order than they were noted
RULE_MARGIN_SECONDS = 0.2

# Rules of finished connections are removed after this time. Otherwise every forged address
# would leave one behind forever and slow down all later measurements.
IDLE_SECONDS = 30

# Packets that a switch sent us before a new rule took effect. A few are normal, a flood leaves
# tens of thousands. Only the first ones are forwarded, so that the rest does not hold up others.
MAX_WAITING_PACKETS = 20
WAITING_SECONDS = 10

# A host normally uses one address. If a network card (MAC address) sends from more than this
# many addresses within SOURCE_WINDOW_SECONDS, the addresses are forged. The AI cannot see such
# a flood, because every forged address is a new flow with a single packet.
# A router behind a switch port would also look like this, so tell the controller about it in the network policy.
# The addresses that the host has used before, at most 10 and always the first one, keep working during a block.
MAX_SOURCES_PER_HOST = 10
SOURCE_WINDOW_SECONDS = 10

# New hosts accepted on one switch port within SOURCE_WINDOW_SECONDS. A flood with forged MAC
# addresses looks like thousands of new hosts. Known hosts behind the port are not affected.
MAX_NEW_HOSTS_PER_PORT = 50
# Hosts remembered per switch. The one that was quiet for the longest time is forgotten first.
MAX_KNOWN_HOSTS = 10000

# Packets for which no rule exists reach the controller: broadcasts, packets to unknown hosts, and the
# first one of every conversation. More than this from one port within SOURCE_WINDOW_SECONDS would keep
# the controller busy for everyone. The rest is ignored.
# Every switch sends such a packet to the controller again: with the seven switches of start.sh, seven times.
MAX_PACKETS_WITHOUT_RULE = 500
# A new conversation also leaves a rule behind. Reading the counters of 6000 rules takes the controller about half
# a second for each switch, so it would be busy with them long after the flood. Answers do not count, because
# a server may have many clients.
MAX_NEW_CONVERSATIONS = Port().new_conversations  # The network policy can change it for a port
# Ignoring them is not enough: they fill the connection between the switch and the controller, and the packets
# of all others wait behind them. So the switch itself drops what one port sends beyond this rate.
# It must allow more than MAX_PACKETS_WITHOUT_RULE, or such a flood would not be reported any more.
MAX_PACKETS_PER_SECOND_AND_PORT = 1000
# ARP between hosts that know each other, and broadcasts, have limits of their own. A server that is flooded from forged
# addresses asks everybody for each of them. If its answers to others had to wait behind that, nobody could reach it.
MAX_ARP_PER_SECOND = 300
# In monitor mode every switch forwards all packets itself, and only sends copies of those without a rule. So many per second and switch
# reach the controller at most. Without this, a single flood sent copies faster than the controller could read them, the rule that ends
# them came too late, and the switches were not measured for up to 69 seconds. Seven switches together can use a quarter of the controller.
MAX_COPIES_PER_SECOND = 500
MAX_BROADCASTS_PER_SECOND = 300

# A new conversation costs the controller some milliseconds. If packets wait although all of this is limited, everybody
# waits behind them, also a host that only asks for the address of another one. Then each port gets this many per second
# until nobody waits any more, so the port that sends the most loses the most.
MAX_PACKETS_WHILE_BUSY = 50
BUSY_SECONDS = 3  # Reported only after this time, because the start of a fast stream can look the same for a moment
# How long a thread of Python may keep others waiting, in seconds. With the usual 0.005, sending a rule often waits for
# the evaluation. At the end of stage 2 the controller then handled about 250 new conversations per second instead of 400.
THREAD_SWITCH_SECONDS = 0.0005

# Only the port where a packet enters the network counts it. Between two switches, an attacker could use up the
# limits of the hosts behind the same port. A packet passes all switches within this time.
ENTRY_SECONDS = 2

# Everything known about a switch is forgotten when it has been away for this long
FORGET_SWITCH_SECONDS = 600

# The confirmations of a fast download are small packets as well, and as many as in a flood. But
# each of them answers at least one full packet of the other side. A flood gets small answers.
MIN_BYTES_PER_CONFIRMATION = 1000

# After the AI did not answer, decide without it for this long, instead of waiting for every switch
AI_PAUSE_SECONDS = 5

# ---- What only works at ports that the network policy describes ----
# A block names the addresses of a flood. Somebody who changes them all the time is not stopped by that. After this
# many floods from one port within BLOCK_SECONDS, everything from the port gets a limited rate. From a router or a
# shared port, only the way to the attacked target is limited, because others use the port as well.
MAX_FLOODS_PER_PORT = 3
MAX_BLOCKS_PER_FLOOD = 5       # With more addresses than this at the same time, the port is limited at once
MIN_SHARE_OF_FLOOD = 0.05      # Of several flows that are a flood together, those below this share are left alone
SLOW_PACKETS_PER_SECOND = 1000
MAX_UNCERTAIN_BLOCKS = 20      # At the same time, if it is not certain who has started the flood
MAX_KNOWN_USERS = 100          # Users of a shared port or router who keep their connection when the port is limited
MAX_CARD_BLOCKS = 20           # Rules for single network cards that belong to another port, for each port
# How long a host with its cable still plugged in may be silent before another port can use its network card address
CARD_SECONDS = 600
# How long the card of a port may be silent before another one can use the same port, for example of a new computer behind
# the same socket. Whoever is there already controls the port, so this only has to be longer than a flood needs. It is
# shorter than a block, or the new computer would be refused again as soon as its block has ended.
NEXT_CARD_SECONDS = 50
# A phone that changes from one access point to another sends at once at the new port, and nothing at the old one. A copy
# of its card sends at both. This is how long to wait to see the difference.
MOVE_SECONDS = 2
# TCP connection attempts per second that are a flood, if they are most of what the port sends, except refusals (RST).
# A client that really works sends at least three packets per connection. Each port also has a fixed limit, see
# network_policy.py.
MIN_SYN_FLOOD = 2000
SYN_SHARE = 0.7
# A receiver confirms at least every 64 KB, which are 45 full packets. Without that nobody wants the packets.
# There are services over UDP that never answer, for example video, so they may be faster.
ANSWERED_SHARE = 1 / 100
FULL_PACKET_BYTES = 1500
MAX_UNANSWERED = {"TCP": 5000, "all": 20000, "any": MAX_NORMAL_PKTS_PER_S}  # Packets per second with TCP, with all protocols, and also answered ones
# The counters for TCP flags are for a whole port. If it is not clear to which conversation this many per second belong,
# the switch gets a counter for this conversation alone, before anybody is blamed.
MIN_UNCLEAR_FLAGS = 200
MIN_RATE_FOR_COUNTERS = 1000   # A slower conversation is never blamed for them
MAX_EXACT_COUNTERS = 100       # Conversations with own counters, for each switch
REFUSED_SHARE = 0.4            # A transfer of which more than this is refused (RST) is no transfer
REFUSING_SECONDS = 1.5         # A host that refuses packets gets this time until the flood behind them is found
LOAD_SECONDS = 3               # Measurements of different switches belong together within this time
MAX_LOAD_SECONDS = 15          # It grows with the time between two measurements, if the computer is busy, up to this
OFTEN_SECONDS = 600            # Whoever has been excused several times within this time is not excused again
USUAL_SECONDS = 120            # How fast a rate becomes the usual one of a sender

# IPv6 is not examined. At most the number of its packets from one port is limited.
IPV6_SETTINGS = ("forward", "limit", "drop")
IPV6_PACKETS_PER_SECOND = 10000

# A block that still drops a flood is renewed before it ends. After some time it has to end once, so that
# everything is judged again.
RENEW_SECONDS = 4
MAX_RENEWALS = 9
MAX_BLOCKS_PER_SWITCH = 1000
MIN_RENEWED_RATE = 1000
COUNTER_REPORT_SECONDS = 5     # The number of dropped packets is reported this often

FLOWS_PER_REQUEST = 500        # The AI rates this many flows in one call
CHARTED_FLOWS = 20             # Measurements per answer that are sent to the dashboard, the fastest first
HEARTBEAT_SECONDS = 2          # The dashboard hears from the controller at least this often
EVENTS_PER_REPORT = 100
MAX_RETRY_SECONDS = 30         # Longest pause between two attempts to reach the dashboard
MAX_MEASUREMENTS = 1000        # Kept for the next report
MAX_REPORTED_RATE = 10 ** 12   # The dashboard refuses larger numbers
NOT_COUNTED = 2 ** 64 - 1      # OpenFlow: the switch does not support this counter
LEAST_PASSED = 100             # Packets per second of new conversations. If fewer reach their target, nobody knows whether it answers
SLOW_ANSWER_SECONDS = 2        # The answer to the first packet of a conversation, which no rule counts, can take this long
MAX_ROUTER_CARDS = 4           # Network cards of one router port whose answers are counted. With more of them, nobody knows all answers
