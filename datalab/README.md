# The data lab

Records the sessions of the *SynGuard Telemetry Dataset* (working title): what the switches count while honest computers work and some
of them attack, with labels, in a closed lab of Mininet and Open vSwitch.

**Only for the closed lab.** `attacks.py` sends floods. Its container has no network at all (`--network none`), `session.py` checks that before
it starts, and `attacks.py` refuses to work without the mark of `session.py`, with other addresses than those of the lab, or with a real network card.

## Record a session

New attempts require host Python 3.11+, Docker and two authorized archive locations
outside the checkout. Provision each once using `python -B -m datalab.archive primary <new-directory>`
and `python -B -m datalab.archive backup <new-directory>`. Set `OUTPUT` and
`ARCHIVE_BACKUP` to those absolute paths. Existing directories are never adopted.
Use distinct physical devices. The launcher rejects identical filesystem device IDs,
but separate partitions alone do not prove physical separation. The default free
space floor is 20 GiB per location. Provisioning does not authorize recording.

```bash
python -m datalab.plan pilot                      # what happens in the sessions of the pilot
datalab/run.sh tree-calm-101                      # one session: about six and a half minutes
PARALLEL=3 datalab/run.sh $(python -m datalab.plan names)   # the whole pilot, three at the same time
python -m datalab.analyse datasets/pilot results figures
```

The name of a session is its seed: `chain-mixed-7` always gives the same plan. The packets themselves are never exactly the same, because
real programs, TCP and the scheduler of the computer take part. Legacy datasets stay in place.
Each new attempt has its own `attempts/<UUID>/` containing `audit/`, sealed `raw/`
and `derived/<build-UUID>/`. No KEEP_RAW flag is needed. Never rebuild in place.
Use `datalab.archive.verify_pair(primary, backup, attempt_id)` before consuming
tables. Only an `accepted` result from both verified catalogs qualifies. A missing
catalog entry, exception or interrupted copy means quarantine. Use
`datalab.manifest.restore(source, new_destination, expected_digest)` for recovery
to a new directory, with the digest from the trusted catalog. Retain partial
attempts, logs and backups. Existing flat analysis commands below refer to legacy data.

| File | What it does |
| --- | --- |
| `networks.py` | The networks, and what is reserved for the final test of a model |
| `plan.py` | Name of a session → network, conditions, honest traffic, attacks, failures |
| `session.py` | Carries out a plan and writes down what really happened |
| `traffic.py`, `attacks.py` | Run inside the computers of the lab |
| `client_observation.py`, `diagnostics.py` | Per-user request outcomes, wall-clock changes and return-path queue samples |
| `labels.py` | Windows → benign, attack, answer or uncertain. Knows neither the features nor the decisions of the controller |
| `quality.py` | The checks that decide whether a session belongs to the data set |
| `build.py` | Recording → tables. Its first lines describe every file of a session |
| `manifest.py` | Compare the files to a separately stored inventory digest |
| `versions.py` | Identify the table format, features, wire format, labels, resolved plan, source tree, model and policy |
| `archive.py`, `launch.py` | Reserve, seal, compare and back up each attempt |
| `analyse.py`, `figures.py` | Describe the recorded sessions. Nothing is trained |

## Recording 2 and tables 2.0.0

All new attempts are marked `control`. PF1 remains a frozen, read-only reference
with tables 1.4.0. Its port request timestamps were copies of reception times.
The legacy reader marks those requests unknown (reason 6). Historical data has
no v2 sequence or producer confirmation. Do not infer a lossless v2 recording
from matching counts of port and flow answers.

The host puts the source inventory, eight version/digest pairs and the effective
duration in `audit/start.json`. The lab checks the mounted source and writes
`raw/provenance.json`. The START frame, run summary and derived source record
must agree. A disabled model has null version and hash, with reason 1. For the
legacy service the launcher checks the existing startup message in the log of
the container started by immutable image ID. This is evidence of loading only.
The table producer has its own inventory in `derived/<build-UUID>/source.json`.

`polls.parquet` records each request with first and final reply times and its
terminal status. Join within one attempt on switch_id, connection_id, poll_id,
request_kind and xid. Pair flow and port by the first three keys. Request kinds
0 and 1 mean flow and port. Status codes 0 through 4 mean complete, partial,
timeout, reset and send_error. Missing timestamp reasons are 2 (not measured),
3 (late), 4 (reset), 5 (missing part) and 6 (legacy). Reason 0 means valid.
`poll_parts.parquet` maps zero-based part indices to raw frame sequences.
Only complete answers become counter and port samples. Monotonic ns are local
to their clock_id. The lab's dispatch timestamp precedes the switch send call.
Do not subtract a host reservation timestamp from a lab reply timestamp.

START consumes sequence 1. Each subsequent data submission consumes one
sequence, even when dropped. LOST covers a gap and END freezes the totals.
Neither control message increments the data count. The worker must see END
and write a durable footer. The supervisor requests a drain over a local pipe
after the workload has stopped. Unexpected EOF, missing drain confirmation,
inconsistent totals or any loss prevents admission. The producer count, LOST
and worker count describe the same losses. They are never added together.
The raw file remains available even if a gap makes further feature replay unsafe.

## Observation version 1

New session metadata includes `elapsed_monotonic`, `observation_version` and
`crowd_rng`. Use monotonic time for elapsed durations. Never compare a shared-RNG
run with an independent-RNG run as if the offered work were identical.
The optional `observation-*` files are covered by the manifest. Their contents
are diagnostic only and do not become labels, features or blocking rules.

The clock file records wall and monotonic readings together four times per
second. The queue file samples the switch-side egress towards each computer
once per second. Queue drops can affect other requests in the same interval.
An unavailable counter is unknown. Parent and child counts must not be added.
The context file joins exceptional outcomes to overlapping intervals, and
the summary lists per-user counts, individual queue layers and missing data.

## Calculate new features without recording again

`counters.parquet` holds every rule in every answer of every switch.

```python
from datalab.build import samples
from telemetry.counters import Meter
meter = Meter()
for sample in samples("datasets/pilot/tree-calm-101/counters.parquet"):
    measured = meter.read(sample)          # rates of all conversations since the last answer
```

A changed definition needs a new `FEATURE_VERSION` in [telemetry/schema.py](../telemetry/schema.py), which also has the dictionary of all columns
(`python -m telemetry.schema`). Only columns with the role `input` may be given to a model: the others would let it learn the lab by heart.
