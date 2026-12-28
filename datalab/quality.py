"""Checks one session. A session that fails a required check does not become a part of the data set, but it is counted and reported.

The limits were written down before the first session was recorded, see document 08 of stage 3A. They are not changed to let a session pass."""
import math

LIMITS = {
    "late_answers": 0.05,           # Share of the seconds in which a switch was not measured in time, for the worst switch
    "attack_rate": 0.5,             # Of the planned rate, at least
    "honest_answers": 0.99,         # Of what an intact network would deliver, outside of attacks and failures
    "packets_low": 0.8, "packets_high": 1.25,  # Packets of an attack that the switch has counted, compared with those that were sent
    "unseen_seconds": 0.05,         # Of an attack: the network card of the attacker has sent less than half of what its record says
    "extra_packets": 0.5,           # Of an attack that is mixed with honest traffic: so many more packets than right before and after it
    "missing_seconds": 0.01,        # At the start and the end of the session, for each switch
    "unmeasured_answers": 0.01,     # Of the answers of the switches while nobody attacks: packets were forwarded without a rule of their own
}
LATE_SECONDS = 1.5
RECOVERY_SECONDS = 10               # After a failure or an attack, clients need some time. TCP waits longer after each loss
EARLIER_SECONDS = 10                # A request that was made shortly before a cable was pulled out has no answer either


def check(name, value, limit, is_passed, detail="", is_required=True):
    return {"check": name, "value": value, "limit": limit, "passed": bool(is_passed), "required": is_required, "detail": detail}


def recording_loss(lost, worker, producer):
    """One loss seen by several observers is still one loss. Never add their counts."""
    def count(value):
        if type(value) is not int or value < 0:
            raise ValueError("Invalid recording count")
        return value

    attempted, enqueued, dropped, last = (count(producer[key]) for key in ("attempted", "enqueued", "dropped", "last_seq"))
    persisted, observed, notified, errors, writes = (count(worker[key]) for key in
                                                     ("persisted", "frames", "lost_frames", "errors", "write_errors"))
    consistent = (attempted == last == enqueued + dropped and enqueued == observed == persisted
                  and count(lost) == notified == dropped)
    missing = max(attempted - persisted, dropped, notified, lost)
    detail = (f"attempted={attempted} enqueued={enqueued} dropped={dropped} persisted={persisted} "
              f"notified={notified} gaps={lost} errors={errors} write_errors={writes} stopped={worker['stopped']}")
    return check("nothing was lost on the way to the recording", missing, 0,
                 consistent and attempted > 0 and not (missing or worker["stopped"] or errors or writes), detail)


def answers(rows, begin, end, switches):
    """rows: switch, requested, received and interval of each answer."""
    inside = [row for row in rows if row["interval"] is not None and begin <= row["received"] <= end]
    late = {switch: round(sum(row["interval"] for row in inside if row["switch"] == switch and row["interval"] > LATE_SECONDS) / (end - begin), 4) for switch in switches}
    share = max(late.values()) if inside else 1.0
    result = [check("time between two answers", share, LIMITS["late_answers"], share <= LIMITS["late_answers"],
                    f"share of the seconds in intervals of more than {LATE_SECONDS} s, per switch: {late}")]
    missing = {}
    for switch in switches:
        seconds = {int(row["received"] - begin) for row in inside if row["switch"] == switch}
        covered = sum(row["interval"] for row in inside if row["switch"] == switch)
        missing[switch] = round(max(0.0, 1 - covered / (end - begin)), 4) if seconds else 1.0
    worst = max(missing.values())
    result.append(check("every switch was measured all the time", worst, LIMITS["missing_seconds"], worst <= LIMITS["missing_seconds"], f"missing share per switch: {missing}"))
    return result


def unmeasured(windows, quiet):
    """Packets without a rule of their own are in no window, and answers can be among them. That is normal in a flood from random addresses.
    At any other time it means that the controller has stopped to look at new conversations, and answered_share is wrong."""
    answers_, gaps = set(), set()
    for row in windows:
        if quiet(row["offset"]):
            name = row["switch"], row["received"]
            answers_.add(name)
            if row["unmeasured_share"] > 0 or row["unmeasured_elsewhere"] > 0:
                gaps.add(name)
    share = len(gaps) / len(answers_) if answers_ else 0.0
    return [check("everything was measured while nobody attacked", round(share, 4), LIMITS["unmeasured_answers"], share <= LIMITS["unmeasured_answers"],
                  f"{len(gaps)} of {len(answers_)} answers of the switches had packets without a rule of their own")]


def attack_rates(attacks):
    """attacks: rows of labels.csv."""
    result = []
    for row in attacks:
        share = row["sent_rate"] / row["planned_rate"] if row["planned_rate"] else 0
        result.append(check(f"{row['attack']} from {row['host']} has reached its rate", round(share, 3), LIMITS["attack_rate"], share >= LIMITS["attack_rate"],
                            f"{row['kind']} with {row['tool']}: {row['sent_rate']:.0f} of {row['planned_rate']:.0f} packets/s"))
    return result


def honest_answers(clients, quiet):
    """clients: rows of clients.csv. quiet: tells for a second whether nothing disturbs it. Every client counts the same, because one
    that asks a thousand times per second would hide all others."""
    totals = {}
    for row in clients:
        if quiet(row["second"], row["host"]):
            asked, answered, expected = totals.get(row["job"], (0, 0, 0))
            totals[row["job"]] = asked + row["asked"], answered + row["answered"], expected + row["asked"] * row["expected"]
    names = {row["job"]: f"{row['profile']} of {row['host']}" for row in clients}
    shares = {job: answered / expected for job, (_, answered, expected) in totals.items() if expected}
    asked, answered, _ = (sum(values) for values in zip(*totals.values())) if totals else (0, 0, 0)
    everybody = sum(shares.values()) / len(shares) if shares else 0.0
    worst = min(shares, key=shares.get, default=None)
    return [check("honest clients are answered while nothing disturbs them", round(everybody, 5), LIMITS["honest_answers"], everybody >= LIMITS["honest_answers"],
                  f"mean of {len(shares)} clients, compared with what an intact network would deliver. Together: {answered} of {asked}"),
            check("the worst honest client", round(shares[worst], 5) if worst else None, LIMITS["honest_answers"], worst is not None and shares[worst] >= LIMITS["honest_answers"],
                  f"{names[worst]} ({worst})" if worst else "", is_required=False)]


def labels_and_counters(attacks):
    """What the switches have counted has to fit to what the attackers say, or a label is wrong."""
    result = []
    for row in attacks:
        name, passed_on = f"{row['attack']} from {row['host']}", row["sent"] * (1 - row["loss"])
        counted, seen = (value / passed_on if passed_on else 0 for value in (row["counted"], row["seen"]))
        most = LIMITS["packets_high"] if row["is_alone"] else math.inf
        result.append(check(f"{name}: packets sent and counted by the switch", round(counted, 3), [LIMITS["packets_low"], None if most == math.inf else most],
                            LIMITS["packets_low"] <= counted <= most, f"{row['sent']} sent, {round(row['counted'])} counted at the entry" + ("" if row["is_alone"] else ", with honest packets")))
        result.append(check(f"{name}: packets sent and seen at its network card", round(seen, 3), [LIMITS["packets_low"], None], seen >= LIMITS["packets_low"],
                            f"{round(row['seen'])} left the computer in this time, with its honest traffic"))
        unseen = row["unseen_seconds"] / row["seconds"] if row["seconds"] else 1.0
        result.append(check(f"{name}: every second of the attack was seen at its network card", round(unseen, 3), LIMITS["unseen_seconds"], unseen <= LIMITS["unseen_seconds"],
                            f"{row['unseen_seconds']} of {row['seconds']} seconds have less than half of the packets of the record"))
        if not row["is_alone"]:  # Honest packets could hide that the attack has not worked
            extra = row["extra"] / passed_on if passed_on else 0
            is_clear = row["sent_rate"] > 0.3 * row["usual_rate"]
            result.append(check(f"{name}: packets that were not there before and after", round(extra, 3), LIMITS["extra_packets"], extra >= LIMITS["extra_packets"],
                                f"usual are {row['usual_rate']:.0f} packets/s" + ("" if is_clear else ", so the attack is too small to be seen"), is_required=is_clear))
        covered = row["in_windows"] / passed_on if passed_on else 0
        result.append(check(f"{name}: share of its packets in windows", round(covered, 3), None, True, "the rest has no rule of its own", is_required=False))
    return result


def everybody_worked(jobs, clients, seconds):
    """A client that has never asked would be missing in every mean."""
    asked = {row["job"] for row in clients if row["asked"]}
    idle = [f"{job['id']} ({job['profile']})" for job in jobs if job["id"] not in asked and job["start"] < seconds]
    return [check("planned clients that have done nothing", len(idle), 0, not idle, ", ".join(idle))]


def values(windows, features, allowed_nan):
    """Values that cannot be right."""
    wrong, empty = [], {}
    for feature in features:
        for row in windows:
            value = row[feature.name]
            if math.isnan(value):
                empty[feature.name] = empty.get(feature.name, 0) + 1
            elif not feature.minimum <= value <= feature.maximum or math.isinf(value):
                wrong.append((feature.name, value))
    surprising = {name: count for name, count in empty.items() if name not in allowed_nan}
    keys = [(row["switch"], row["port"], row["target"], row["group"], row["received"]) for row in windows]
    return [check("values outside of their range", len(wrong), 0, not wrong, str(wrong[:5]) if wrong else ""),
            check("missing values that should be there", sum(surprising.values()), 0, not surprising, f"missing: {empty}"),
            check("windows that exist twice", len(keys) - len(set(keys)), 0, len(keys) == len(set(keys)))]


def is_accepted(checks):
    return all(one["passed"] for one in checks if one["required"])
