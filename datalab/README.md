# The data lab

Records the sessions of the *SynGuard Telemetry Dataset* (working title): what the switches count while honest computers work and some
of them attack, with labels, in a closed lab of Mininet and Open vSwitch.

**Only for the closed lab.** `attacks.py` sends floods. Its container has no network at all (`--network none`), `session.py` checks that before
it starts, and `attacks.py` refuses to work without the mark of `session.py`, with other addresses than those of the lab, or with a real network card.

## Record a session

Docker is needed, and about 20 GB of free space, below which `run.sh` does not start another session.

```bash
python -m datalab.plan pilot                      # what happens in the sessions of the pilot
datalab/run.sh tree-calm-101                      # one session: about six and a half minutes
PARALLEL=3 datalab/run.sh $(python -m datalab.plan names)   # the whole pilot, three at the same time
python -m datalab.analyse datasets/pilot results figures
```

The name of a session is its seed: `chain-mixed-7` always gives the same plan. The packets themselves are never exactly the same, because
real programs, TCP and the scheduler of the computer take part. The sessions go to `datasets/`, which Git ignores.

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
| `manifest.py` | One SHA-256 per file, to prove later that nothing has changed |
| `analyse.py`, `figures.py` | Describe the recorded sessions. Nothing is trained |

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
See the [observation notes](../docs/research/stage-3b/33_GOZLEM_KANALLARI.md).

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
