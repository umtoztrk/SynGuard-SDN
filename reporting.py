"""What the dashboard learns: every attack as one event, and how the controller is doing."""
from dataclasses import dataclass, field
import os
import random
import time
import uuid

from os_ken.lib import hub
import requests

from limits import AI_URL, BLOCK_SECONDS, EVENTS_PER_REPORT, HEARTBEAT_SECONDS, LOAD_SECONDS, MAX_RETRY_SECONDS, say


@dataclass
class Event:
    """One attack, or one reaction of the network to it, as it is stored in the incident archive.
    An attack that crosses several switches is one event with one state per switch."""
    kind: str
    reason: str
    src_mac: str = None
    src_ip: str = None
    dst_ip: str = None
    rate: float = None
    probability: float = None
    decision_ms: float = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    started: float = field(default_factory=lambda: time.monotonic())
    last_seen: float = field(default_factory=lambda: time.monotonic())
    ends: float = field(default_factory=lambda: time.monotonic() + BLOCK_SECONDS)  # What is seen later is a new attack
    revision: int = 0  # Counts the reports, so that an older one never replaces a newer one
    # Per switch: pending, installed, dropping, expired, failed, missing, monitor, limited or none
    states: dict = field(default_factory=dict)
    dropped: dict = field(default_factory=dict)  # Per switch and rule: packets and bytes
    card_policy: bool = False  # The "forged" family covers both card policy and IP address alerts.
    target_scope: str = None  # The actual extent of a decision, not an inferred victim.
    ingress_port: int = None
    dst_mac: str = None
    counter_deferred: bool = False

    def as_report(self):
        states, dropped = dict(self.states), list(self.dropped.values())
        # The worst state counts: one switch that lets the attack through is what matters. But only the first
        # switch on the way has something to drop.
        block = next((s for s in ("failed", "missing", "pending", "monitor", "limited", "dropping", "installed", "expired")
                      if s in states.values()), "none")
        return {
            "kind": self.kind, "reason": self.reason,
            **({"card_policy": True} if self.card_policy else {}),
            **({"counter_deferred": True} if self.counter_deferred else {}),
            **({"target_scope": self.target_scope, "ingress_port": self.ingress_port} if self.target_scope else {}),
            **({"dst_mac": self.dst_mac} if self.dst_mac else {}),
            "src_mac": self.src_mac, "src_ip": self.src_ip, "dst_ip": self.dst_ip, "packets_per_second": self.rate,
            "probability": self.probability, "decision_ms": self.decision_ms, "block": block,
            "dropped_packets": sum(packets for packets, _ in dropped) if dropped else None,
            "dropped_bytes": sum(size for _, size in dropped) if dropped else None,
            "switches": [str(dpid) for dpid in sorted(states)]}


def memory_in_use():
    """Megabytes, or None if the system does not tell."""
    try:
        with open("/proc/self/statm", encoding="ascii") as f:
            return round(int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 2 ** 20, 1)
    except (OSError, ValueError, AttributeError):
        return None


def plain(text):
    """Text as the dashboard accepts it."""
    return "".join(c if " " <= c <= "~" else "?" for c in text)[:200]


class Reporting:
    """The part of the controller that reports. It uses the attributes of DDoSDetectionController."""
    # Returns the event of an attack. The same attack on another switch, or seen again before its
    # block ends, belongs to the same event.
    def _event(self, kind, key, states=(), **details):
        now = time.monotonic()
        with self.attack_lock:
            for old in [k for k, event in self.known_attacks.items() if now >= event.ends]:
                del self.known_attacks[old]
            event = self.known_attacks.setdefault((kind, key), Event(kind, **details))
            event.states.update(states)
            event.last_seen = now
            if details.get("rate"):
                event.rate = max(event.rate or 0, details["rate"])  # The archive shows how strong it was at most
            return event

    # The event itself is queued, not a copy, so the dashboard always gets its latest state.
    def _report(self, event):
        self.reports.put(event)
        if self.telemetry:
            self.telemetry.event(event)

    # Writes everything that is new to the disk at once, also while the dashboard does not answer.
    def _store_reports(self):
        items = [self.reports.get()]
        while len(items) < 5000 and not self.reports.empty():
            items.append(self.reports.get())
        events = {}
        for item in items:
            if isinstance(item, Event):
                events[item.id] = item
            else:
                self.measurements.extend(item)
        rows = []
        for event in events.values():
            event.revision += 1
            rows.append((event.id, event.revision, event.kind not in ("reply", "echo", "burst_candidate", "slow_flood"), self.unsent.epoch + event.started,
                         self.unsent.epoch + event.last_seen, event.as_report()))
        if rows:
            self.unsent.put(rows)
        self.something_new.set()

    def _post(self, measurements, events):
        try:
            return self.report_session.post(f"{AI_URL}/report", timeout=4, allow_redirects=False, json={
                "measurements": measurements, "events": events, "controller": self._health()}).status_code
        except requests.RequestException as e:
            return type(e).__name__

    def _send_reports(self):
        self.something_new.wait(HEARTBEAT_SECONDS)
        self.something_new.clear()  # The heartbeat tells the dashboard that this is real silence.
        rows = self.unsent.take(self.events_per_report)
        is_alone = self.events_per_report == 1
        # While a refused event is searched, nothing else in the report may be the reason
        measurements = [] if is_alone else [self.measurements.popleft() for _ in range(min(len(self.measurements), 400))]
        status = self._post(measurements, [report for _, _, report in rows])
        if status == 400 and (is_alone or not rows) and self._post([], []) == 400:
            status = "refuses every report, so its version may be another one"  # No incident is the reason
        # Everything except 200 is sent again with the next report. The event ID prevents a second entry
        # in the archive. 400 means that something in the report is not valid: the events are then
        # sent one by one, so that only the wrong one is kept back.
        if status == 200:
            self.unsent.done([(name, revision) for name, revision, _ in rows])
        elif status == 400 and is_alone and rows:
            say(f"[!] The dashboard refuses this incident: {rows[0]}")
            self.unsent.refuse(rows[0][0])
        self.events_per_report = 1 if status == 400 else min(self.events_per_report * 4, EVENTS_PER_REPORT)
        if status == 200:
            self.retry_seconds = 0
            if len(self.unsent) or self.measurements:
                self.something_new.set()  # There is more
                hub.sleep(0.2)
        elif status == 400:
            self.something_new.set()
            hub.sleep(0.2)
        else:
            # Twice as long after each failure. Without the random part, several controllers would return together.
            self.retry_seconds = min(max(1, self.retry_seconds * 2), MAX_RETRY_SECONDS)
            say(f"[!] The dashboard did not accept a report ({status}). Incidents waiting: {len(self.unsent)}. "
                f"Next attempt in {self.retry_seconds} seconds.")
            hub.sleep(self.retry_seconds * random.uniform(0.8, 1.2))

    # How the controller is doing, for the dashboard
    def _health(self):
        now = time.monotonic()
        ages = []
        for dpid, datapath in list(self.datapaths.items()):
            connection, measured = self.measured.get(dpid, (None, 0))
            # A measurement of the last connection says nothing about this one
            since = measured if connection is datapath else self.connected.get(dpid, now)
            ages.append(max(0, now - since))  # Another thread can be faster than this one
        blocks = list(self.rules.values())
        (since, before), (_, packets) = self.packet_ins[0], self.packet_ins[-1]
        problems = [f"Switch {dpid} does not support {what}" for dpid, what in sorted(self.without)]
        problems += [f"Switch {dpid} does not count packets" for dpid in sorted(self.uncounted)]
        if self.window > LOAD_SECONDS:
            problems.append("The computer is busy: the switches are measured less often than every second, so floods are found later")
        if self.unsent.problem:
            problems.append("Waiting incidents are not on the disk: " + self.unsent.problem)
        with self.stats_lock:
            timing = self.poll_timing.summary() if self.poll_timing.total else None
        return {
            **({"port_timing": timing} if timing else {}),
            "switches": len(ages), "oldest_measurement": round(max(ages, default=0), 1),
            "ai_works": self.ai_works, "mitigation": "monitor" if self.monitor_only else "block",
            "uptime": round(now - self.started), "memory_mb": memory_in_use(),
            "packets_per_second": round((packets - before) / max(now - since, 1), 1),
            "queue": self.unsent.state(),
            "blocks": {"installed": len(blocks), "dropping": sum(block.is_dropping for block in blocks)},
            "rules": max([sum(list(counts.values())) for counts in list(self.rule_counts.values())], default=0), "max_rules": self.policy.max_rules,
            "ipv6": "forward" if self.monitor_only else self.ipv6, "policy": self.policy.source and plain(self.policy.source),
            "problems": [plain(text) for text in problems[:10]]}
