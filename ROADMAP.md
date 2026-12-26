# Roadmap

The plan for branch `feature/platform-v2`. Reliability comes first, new features later. Every stage ends with tests, a report
and local commits, and the next one starts only when the owner agrees. The starting point is the tag `checkpoint-2026-12-23`.

Until stage 2, other models reviewed every stage. Since stage 2.5 this is no longer required, by decision of the owner of
24 December 2026: changes are checked by the author, with tests and measurements in the lab.

| Stage | Content | State |
| --- | --- | --- |
| 1 | Protect the current version, plan | Done, accepted by the owner on 23 December 2026 |
| 2 | Reliability and correct blocking | Done, accepted by the owner on 24 December 2026 |
| 2.5 | Reliability, performance and a solid architecture | Done on 24 December 2026, [report](docs/reports/ASAMA_2_5_RAPORU.md) waits for the owner |
| 3A | AI research and training strategy | Done, accepted by the owner on 24 December 2026, [summary](docs/research/stage-3a/00_YONETICI_OZETI.md) |
| 3B | Telemetry and data set | 3B-1 done. 3B-2 [pilot review](docs/research/stage-3b/00_YONETICI_OZETI.md) in progress. G1 open. 3B-3 (240 sessions) not started |
| 3C | Training of new models | Planned |
| 3D | Comparison of the models and integration | Planned |
| 4 | Operator features and dashboard | Planned |
| 5 | Complete tests and optimisation | Planned, grows with every stage |
| 6 | Documents and academic report | Planned |

## Risk register

The risks that were open at the end of stage 1. The numbers stay the same in all later reports. The numbers in brackets
are findings of the stage 1 reviews (G: Gemini, O: Opus, 1 to 3: the round).

"Protected port" means a switch port that the [policy file](#stage-2-reliability) describes. All values are measured with
real rule tables: in the emulator of the tests, or in the Mininet lab.

| ID | Severity | Risk | Stage | State |
| --- | --- | --- | --- | --- |
| SG-H1 | High | A flood that changes its MAC address or target IP address faster than it is measured gets through (O3 F1, G1 F-05.1, G2 F-02) | 2 | Closed at described ports. Open at undescribed ones |
| SG-H2 | High | The detection is one threshold: up to 49,500 small packets/s from one host with three addresses, and floods of larger packets below 50,000/s, are not noticed (O3 F2, O2 F2, G1 F-05.2) | 2 (rules), 3B to 3D (model) | Partly solved: sums, connection attempts and unanswered packets have limits. Slower floods stay for stage 3 |
| SG-H3 | High | Many forged network cards, each slower than an honest client, get the client blocked (O2 F3) | 2 | Closed at described ports. Open at undescribed ones |
| SG-H4 | High | A flood below 50,000/s can hide behind a fast download from the same server (G2 F-03) | 2 | Closed for connection attempts, UDP and packets that the server refuses. Small packets inside the real connection can still hide |
| SG-M1 | Medium | A host that copies the MAC and IP address of another one gets the owner blocked for 60 s (O2 F5, O3 F6, G1 F-02.1) | 2 | Closed at described ports. Open at undescribed ones |
| SG-M2 | Medium | Normal transfers above about 600 Mbit/s are blocked (O1 M2, O2 F9, O3 F11) | 2 | Closed for TCP. UDP above 50,000/s needs an entry in the policy |
| SG-M3 | Medium | The number of rules on a switch and the size of the archives have no limit (O1 M3, O2 F16, O3 F8 and F14) | 2 | Closed |
| SG-A1 | High | The model decides like one threshold: below 128 bytes and above 16,529 packets/s, in all 195 cells of its trees (O2 F8, O3 F12, G2 F-08) | **3A, first item** | Explained in 3A: the training data have one attack. Open until 3D |

New risks that were found during stage 2 and were not fully solved there. The limits are in the README.

| ID | Severity | Risk | Stage |
| --- | --- | --- | --- |
| SG-N1 | Medium | Hosts at described ports can send up to 50,000 small and 50,000 large packets/s together to one target, if each stays below its own limits or one confirms the packets of the other (Opus R8). If the target is behind a router port and the helper behind another one, this is possible for each pair. After a limit, up to 100 known users may still use these 50,000 (Opus S3-01) | 3B |
| SG-N2 | Medium | A flood from behind a router that changes its address every second arrives for up to six seconds before the way to the target is limited | 3B |
| SG-N3 | Medium | The controller handled about 400 new conversations per second in the lab. Above that, new connections behind the busiest port had to wait | 2.5, closed |
| SG-N5 | Medium | A flood in pulses of less than a second arrives in part: 0 to 30 % with a pulse every 2 to 5 seconds, 50 % and more with one every 20 seconds (Opus S3-10, measured again in stage 2.5) | 3B |
| SG-N6 | Low | If two users behind different ports have the same address, refused packets of one (up to 10,000/s in the tests) are not stopped, because nobody can tell whose they are (Opus S3-07) | not planned, unique addresses solve it |
| SG-N7 | Low | A flood shorter than about three seconds can name the victim in the archive, if the victim has sent the first packet (Opus S3-13) | 4a, when incidents can be corrected |
| SG-N4 | Low | At shared ports without a list of cards, nobody can tell which of two users of the same card is the owner (Gemini F-02) | not planned, `macs` solves it |

### Review of all open risks in stage 2.5

"Described" means that the port has a type in the network policy. Values with * are measured in the lab, the others in the emulator.

| ID | Now | Root cause | What was done or is possible | Depends on | Next stage and when it is done |
| --- | --- | --- | --- | --- | --- |
| SG-H1, SG-H3 | Closed at described ports. At others, the flood arrives, but honest hosts keep 100 % | The controller does not know which ports lead to another switch. So it cannot say what one sender is | Guessing would hit innocent hosts, so nothing was changed. The controller can propose a policy from the real topology, and the owner confirms it | Topology with link state | 4d: a new network gets a proposed policy with one command, and nobody has to write the file |
| SG-M1 | Closed at described ports. At others, the owner loses about 2 s once instead of 60 s | Until the first measurement, both look the same | Blocks belong to a port since stage 2 | As above | 4d |
| SG-H2 | Partly: sums, attempts and unanswered packets have limits. Slower floods are not found | The controller sees packets, bytes and time of a flow, and the model is one threshold | More rules of this kind would stop busy services. It needs other values | 3B telemetry, SG-A1 | 3D: a slower flood is found, with the measured rate of wrong blocks |
| SG-H4 | Closed for connection attempts, UDP and refused packets. Small packets inside a real connection still arrive | Whether a confirmation is real is only visible in the sequence numbers of TCP, which OpenFlow does not report | Nothing without looking into packets | 3B: samples of packets | 3B decides whether samples are worth their cost |
| SG-M2 | Closed for TCP. UDP above 50,000/s needs an entry in the policy | UDP has no confirmations, so a fast stream and a flood look the same | Accepted. An entry is a decision of the owner | - | Done |
| SG-M3 | Closed. Stage 2.5 closed a gap: rules sent since the last question were not counted, up to 6,604 instead of 5,000 for one port | Two threads, and an answer that is older than the last rules | Rules count from the moment they are sent | - | Done |
| SG-N1 | Open | A helper really confirms. All routers count as one place, because answers may come back another way | A limit for confirmed traffic would hit fast transfers | 3B: who confirms what, per router | 3B |
| SG-N2 | Open, up to six seconds | Counters are read once per second, and each address is new | Reading more often is affordable now, see the measurements. It changes every threshold, so it belongs to the new telemetry | 3B | 3B: at most three seconds |
| SG-N3 | Closed: about 2,700 new conversations per second instead of 290 to 360 in the benchmark. With Open vSwitch\* 864 of 900 per second instead of 312, at half the CPU time. The switch still passes on at most 1,000 per second and port | Two thirds of the time went into reading the same rules again every second, and into waking threads | See [performance](docs/security/performance/README.md) | - | Done |
| SG-N4 | Solved by `macs` in the policy | Two users of the same card cannot be told apart | - | - | Done, stays in the README |
| SG-N5 | Open. Sparse pulses pass more than stage 2 had measured: up to 30 % with one every 5 s, 50 % and more with one every 20 s | A pulse is over before it is measured. The first refusals are excused, because they can belong to something normal | Longer blocks would hit whoever is blocked by mistake | 3B: faster telemetry | 3B: at most 10 % of pulses of 0.9 s every 5 s |
| SG-N6 | Accepted | Two users with the same address | Unique addresses solve it | - | Stays in the README |
| SG-N7 | Smaller: a flood that has ended does not become an answer any more (end of stage 2) | The decision needs both directions of a conversation, and a short flood shows only one | Correct incidents by hand | 4a | 4a |

Acceptance criteria:

- **SG-H1** On a protected port, a flood of 40,000 packets/s that changes its MAC address or its target every 1.0, 0.7 or
  0.3 s reaches the target with at most 10 % of its packets over 60 s, and is reported. Other hosts keep at least 95 %.
- **SG-H2** Stage 2: 49,500 small packets/s from one host with three addresses, a SYN flood of 5,000/s, and a one-way
  flood of 30,000 large packets/s are stopped within 5 s. Stage 3: a model or rule that finds slower floods, with its
  rate of wrong blocks measured. Until then the lowest rate that is found stays in the documents.
- **SG-H3** An attacker with 40 forged cards on a protected port does not cause a single block of an honest client that
  sends 5,000 small packets/s.
- **SG-H4** A SYN flood or UDP flood of 30,000 packets/s during a download from the same server is stopped within 5 s,
  and the download goes on.
- **SG-M1** While another protected port floods the server with a copied MAC and IP address, the owner keeps at least 95 %
  of its packets.
- **SG-M2** A TCP transfer of 170,000 full packets/s (2 Gbit/s) with its confirmations is not blocked for 60 s.
- **SG-M3** The rules of a switch never exceed the limit in the policy, and conversations above it still work. The
  database of the backend and the queue of the controller stay below a fixed size, and never drop anything without a count.

## Stage 2: reliability

Finished parts, with the letters of the stage 1 findings (G: Gemini, O: Opus, 1 to 3: the round):

1. **Know the ports.** Done with the [network policy](README.md#network-policy). The port is part of every measured rule and
   of every block. At described ports a network card is bound to its port, and floods are added up per port. This closed a
   copied identity (G1 F-02.1, O2 F5, O3 F6 and F7), changing addresses (O3 F1, G1 F-05.1, G2 F-02), many cards (O2 F3),
   prepared addresses (G1 F-02.3), blocked gateways (O1 L2) and moving hosts (O2 F6). The tests got a network of switches
   with real rule tables (O2 F14, O3 F13, G2 F-11).
2. **Protect the control channel.** Rules per switch and per port are limited (rest of O1 M3, O2 F16, O3 F8). Above the
   limit conversations share rules instead of failing.
3. **Know what a block does.** Pending, installed, dropping, expired, failed, missing, with the dropped packets.
4. **Keep incidents on disk.** A SQLite file next to the controller. The archive and the audit log of the backend have a
   limit, and audit entries wait while the database is locked (G1 F-11, G2 F-12, O3 F14).
5. **Separate forwarding from security.** Four tables on each switch. In monitor mode the switches forward everything
   themselves (O2 F10). IPv6 is a setting.
6. **Block less, and find more.** Rules know the IP protocol, transfers that are confirmed have no limit, services can be
   allowed, and TCP connection attempts have their own counter (G2 F-03, O1 M2, O2 F2 and F9, O3 F2 and F11).
7. **Run for a long time.** See the measurements in the [security review](docs/security/SECURITY_REVIEW.md#measurements).

Moved to later, with the reason:

| Item | Stage | Reason |
| --- | --- | --- |
| A switch that claims the ID of another one (G1 F-06) | 4e | It needs a list of certificates and switch numbers. Mutual TLS already keeps strangers out. |
| VLANs that are kept apart (G2 F-06) | 4d | It changes how every address is learned. The limits are in the README. |
| Loops in the network | 4d | It needs the real topology, which stage 4d reads from the switches. |
| WAL mode of the backend database | rejected | All programs that open the file need shared memory. On bind mounts of Docker Desktop that is not reliable, and one process does not need it. |

## Stage 2.5: reliability, performance, architecture

1. **All open risks** reviewed, see the table above.
2. **Honest users.** Two causes of losses in the random networks are gone: a server that answers forged questions is recognised
   as a victim, and a client whose address was used is released.
3. **Performance.** Measured with [switches.py](docs/security/performance/switches.py), which speaks OpenFlow with the real controller.
   The three slowest parts of OS-Ken are replaced in `fast_openflow.py`, and tests compare them with the original.
4. **Endurance.** 60 minutes with attacks and failures, and a new lab scenario `recover`. The test found two mistakes, which are corrected.
5. **Architecture.** Notes have their lifetime where they are declared, the longest functions are split.
6. **Tests.** Each of the seven protections that no test had noticed has a test of its own.

The results are in the [security review](docs/security/SECURITY_REVIEW.md#stage-25) and, in Turkish, in the [stage report](docs/reports/ASAMA_2_5_RAPORU.md).

## Stage 3: the model

What stage 3A has found, in Turkish in [docs/research/stage-3a](docs/research/stage-3a/00_YONETICI_OZETI.md):

- **SG-A1 is explained.** For everything that the controller can send, the present model decides exactly like the rule "below 128 bytes and more than
  16,529 packets/s". All 195 cells of its trees were checked, not only samples. This rule is the baseline of every comparison (O2 F8, O3 F12, G2 F-08).
- **The cause is the data.** All attacks of the data set come from one sender in one recording of six minutes. The rate in the data set is the speed of one answer
  in that lab and not the speed of the attack. With answers that take 0.1 ms longer, the model would know 26 % of the same attacks.
- The model was trained with the 80 % of the notebook. 85 % of the records behind the published 99.6 % were training records.
- The data set is <https://data.mendeley.com/datasets/236bd4cjmk/2> (CC BY 4.0). The local file has the published SHA-256.
- The LSTM has never seen a time series: its windows are ten different flows.
- **Proposal:** first an own data set from the counters of the controller, then simple models against tuned rules. A model that is not better is not added.
- The four features were chosen mainly because the controller could see little more. Larger data sets, other features and training
  from the beginning are possible.
- The present model files stay unchanged. No new model is activated without the approval of the owner.
- Data sets stay out of Git.

### 3A: research and strategy

- First item: SG-A1. Examine the notebook and the data set: origin, licence, how the columns are calculated, duplicates, and whether rows of
  one capture session are in both training and test data.
- Compare public data sets and features. For each feature: can a switch or the controller measure it live, and at what cost?
- Decide about methods, splits by capture session, measures, and what "better than the baseline" means.

*Done when* the owner can decide with a written plan, and nothing has been trained.

### 3B: telemetry and data set

The detailed proposal is in [11_UYGULAMA_YOL_HARITASI.md](docs/research/stage-3a/11_UYGULAMA_YOL_HARITASI.md). The owner has chosen strategy D.

- **3B-1, done:** features and recordings in `telemetry/`, off by default, and the lab in `datalab/`. No decision of the detection has changed.
- **3B-2, in progress.** All 12 recordings passed the 257 required checks. The coverage review moved 41 windows in session 111
  and four in session 106 to the uncertain class. The thirteenth feature measures traffic absent from the windows at a port
  (features 1.2.1, tables 1.2.0). Open vSwitch uses one memory pool. Four [archived controls](docs/research/stage-3b/04_PILOT_SONUCLARI.md)
  were reprocessed. The [follow-up review](docs/research/stage-3b/11_G1_ETIKET_VE_PORT_DOGRULAMASI.md) found no additional
  recorded event attributable to a separate port table once existing audit columns were included. In each mode two
  clocks verified 15 minutes of ordinary forwarding alongside offline counter processing and delivery of archived
  incidents. The [next checks](docs/research/stage-3b/12_G1_CANLI_KONTROLLER.md) confirmed ordinary forwarding on four
  isolated topologies and ten new controller incidents in the dashboard in each of two 15-minute tests. Four fresh
  mixed scenarios and a sustained 15-minute test with live mixed traffic remain open. The owner
  decides [G1](docs/research/stage-3b/09_G1_DEGERLENDIRMESI.md).
- **3B-3 requires separate approval.** The 240 sessions and the 60-minute endurance test (Y-1 of stage 2.5) have not started.

Still open for this stage:

- The values that 3A has chosen, measured in the controller, with their cost in the benchmark of stage 2.5.
- Faster measurement, or samples of packets: SG-N1, SG-N2, SG-N5 and SG-H4 depend on it.
- Sessions recorded in the lab as a second test set, because the columns of public data are calculated in another way than live
  values. It is always reported separately.

### 3C: training

- A repeatable script for training and evaluation, with splits by capture session instead of random rows.
- The same sessions for all methods: rules, XGBoost, XGBoost with rules, Random Forest and LSTM.

### 3D: comparison and integration

- For each method how much better or worse than the baseline it is, also if the answer is "not better". A model is worth its effort only
  if it is better.
- Slower floods (rest of SG-H2), with the measured rate of wrong blocks.
- Integration beside the present model, and activation only with the approval of the owner.

## Stage 4: operator features

Split into parts that are finished one by one:

- **4a** Incident work: state, assignment, notes, timeline, filters, CSV. Roles admin, analyst and viewer, checked by the
  server at the login of each area (G1 F-14). Audit log page. Buttons without a function are removed (G1 F-15).
- **4b** Modes: monitor, approval, automatic. Manual block and safe undo, both in the audit log.
- **4c** Metrics for Prometheus, a Grafana dashboard, health page.
- **4d** Real topology with link state, a proposed network policy made from it (SG-H1, SG-H3 and SG-M1 at ports that nobody has described), and the reason of each decision. The chart counts all flows, not only the 20
  fastest (G1 F-12.2, G2 F-13).
- **4e** Two-factor login, list of sessions, notifications, HTTPS setup, model versions.

## Stage 5: tests and optimisation

Besides the tests of each stage: a real mutual TLS connection, the controller with its real threads, the LSTM service
with TensorFlow, and starting all containers in the CI (G1 F-13).

## Suggestions that are changed, and why

| Suggestion | Plan | Reason |
| --- | --- | --- |
| Narrow blocks as far as possible | IP protocol yes, ports no | A rule per port multiplies the rules. One port scan would fill the table of a switch. |
| SHAP library | `pred_contribs` of XGBoost | It calculates the same exact values without a new dependency. Packet rate and time between packets are one value here, so their shares are shown together. |
| ROC-AUC and PR-AUC for the fixed rules | Only for methods with a score | A rule answers yes or no. It has one point on the curve, not an area. |
| PDF reports | Print view of the browser | A PDF library on the server is a large dependency for one page. |
| Manual blocks from the dashboard | The controller fetches them with its report | The controller has no open port except OpenFlow, and it should stay that way. |
| Model updates in the dashboard | Approve only, no upload | Whoever can upload a model decides who is blocked. Files are placed by the operator and checked by their hash. |
| E-mail and webhooks | Off by default, address only from the configuration | Addresses from the browser would let an account reach internal services. |
| Topology from LLDP | Shown, and proposed as a policy that the owner confirms. Never used for a security decision by itself | A host can forge LLDP packets. |

## Decisions for the owner

1. *Answered on 24 December:* the notebook and the source of the data set. Stage 3A has confirmed the source and the licence (CC BY 4.0).
2. *Decided on 23 December:* IPv6 becomes a setting, and it is not blocked by default. (stage 2)
3. What the present role "user" becomes. The plan is "viewer", because it can only read today. (stage 4a)

## Not planned

- Claims about production use. Hardware switches and real networks are not available for tests.
- Rewriting the Git history. The published password hashes stay a task for the owners of those accounts, see the
  [security review](docs/security/SECURITY_REVIEW.md).
