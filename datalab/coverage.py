"""How many packets of a switch are in no window, because the switch has forwarded them by its default rule. In monitor mode this happens
as soon as the limit of the copies is reached: the controller does not hear of new conversations any more, so they get no rule."""
import math

import pyarrow.compute as pc
import pyarrow.parquet as pq

from datalab import labels
from limits import NOT_COUNTED
from switch_rules import FORWARD


def missing_packets(path):
    """path: counters.parquet. Returns for (switch, received) the most packets of this window that can be missing. An answer is not in the
    result if nobody knows: the rule was not there, was not counted or is new, or no later answer shows what has arrived late.

    The default rule does not tell the port, so this is a limit for each port of the switch, not the number of one port. It is read from
    the table and the priority, because its kind is "other"."""
    columns = ["answer", "switch", "connection", "received", "table", "priority", "packets", "age", "requested", "cookie"]
    data = pq.read_table(path, columns=columns)
    heads = data.select(columns[:4]).group_by(columns[:4]).aggregate([]).sort_by("answer")
    defaults = data.filter(pc.and_(pc.equal(data["table"], FORWARD), pc.equal(data["priority"], 0)))
    by_answer = {}
    for row in defaults.to_pylist():
        number = row["answer"]
        by_answer[number] = None if number in by_answer else row
    previous, counted, result = {}, {}, {}
    for head in heads.to_pylist():
        switch = head["switch"]
        before, now = previous.get(switch), by_answer.get(head["answer"])
        previous[switch] = now
        if (before and now and before["connection"] == now["connection"] and before["cookie"] == now["cookie"]
                and now["age"] is not None and before["age"] is not None and now["age"] > before["age"]
                and None not in (before["packets"], now["packets"]) and NOT_COUNTED not in (before["packets"], now["packets"])
                and now["packets"] >= before["packets"]):
            packets = now["packets"] - before["packets"]
            # The counters are late, so packets of the last window can be in this answer
            if switch in counted and now["requested"] - before["received"] >= labels.COUNTED_AFTER:
                result[switch, before["received"]] = counted[switch] + packets
            counted[switch] = packets
        else:
            counted.pop(switch, None)
    return result


def audit_recorded(windows, path):
    """Gives the windows of an older recording the labels that labels.label would give today. Returns how many have changed. The
    recording itself stays as it is."""
    mixed = (windows.label == labels.ATTACK) & (windows.why == labels.MIXED)
    if not mixed.any():
        return 0
    missing = missing_packets(path)
    rejected = [i for i, row in windows.loc[mixed].iterrows() if row.unmeasured_share != 0 or not labels.is_covered(
        row.attack_share * row.rate * row.interval, missing.get((row.switch, row.received), math.inf))]
    if rejected:
        windows["why"] = windows.why.astype(str)
        windows["label"] = windows.label.astype(str)
        windows.loc[rejected, ["label", "attack_share", "why"]] = [labels.UNCERTAIN, float("nan"), labels.INCOMPLETE]
    return len(rejected)
