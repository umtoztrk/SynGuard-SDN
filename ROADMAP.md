# Roadmap

The plan for branch `feature/platform-v2`. Reliability comes first, new features later. Every stage ends with tests, independent
reviews and a local commit. Two models did the reviews until the second round of stage 2. Then the quota for Gemini was used
up, and the owner decided that Claude Opus does them alone. The starting point is the tag `checkpoint-2026-12-23`.

| Stage | Content | State |
| --- | --- | --- |
| 1 | Protect the current version, plan | Done, accepted by the owner on 23 December 2026 |
| 2 | Reliability and correct blocking | Done on 24 December 2026, waits for the owner |
| 3 | Model quality and benchmark | Planned |
| 4 | Operator features | Planned |
| 5 | End-to-end tests and CI | Planned, grows with every stage |
| 6 | Documents and the Turkish report | Planned |

## Risk register

The risks that were open at the end of stage 1. The numbers stay the same in all later reports. The numbers in brackets
are findings of the stage 1 reviews (G: Gemini, O: Opus, 1 to 3: the round).

"Protected port" means a switch port that the [policy file](#stage-2-reliability) describes. All values are measured with
real rule tables: in the emulator of the tests, or in the Mininet lab.

| ID | Severity | Risk | Stage | State |
| --- | --- | --- | --- | --- |
| SG-H1 | High | A flood that changes its MAC address or target IP address faster than it is measured gets through (O3 F1, G1 F-05.1, G2 F-02) | 2 | Closed at described ports. Open at undescribed ones |
| SG-H2 | High | The detection is one threshold: up to 49,500 small packets/s from one host with three addresses, and floods of larger packets below 50,000/s, are not noticed (O3 F2, O2 F2, G1 F-05.2) | 2 (rules), 3 (model) | Partly solved: sums, connection attempts and unanswered packets have limits. Slower floods stay for stage 3 |
| SG-H3 | High | Many forged network cards, each slower than an honest client, get the client blocked (O2 F3) | 2 | Closed at described ports. Open at undescribed ones |
| SG-H4 | High | A flood below 50,000/s can hide behind a fast download from the same server (G2 F-03) | 2 | Closed for connection attempts, UDP and packets that the server refuses. Small packets inside the real connection can still hide |
| SG-M1 | Medium | A host that copies the MAC and IP address of another one gets the owner blocked for 60 s (O2 F5, O3 F6, G1 F-02.1) | 2 | Closed at described ports. Open at undescribed ones |
| SG-M2 | Medium | Normal transfers above about 600 Mbit/s are blocked (O1 M2, O2 F9, O3 F11) | 2 | Closed for TCP. UDP above 50,000/s needs an entry in the policy |
| SG-M3 | Medium | The number of rules on a switch and the size of the archives have no limit (O1 M3, O2 F16, O3 F8 and F14) | 2 | Closed |
| SG-A1 | High | The model decides like one threshold: below 128 bytes and above 16,529 packets/s, in 400,000 of 400,000 random cases (O2 F8, O3 F12, G2 F-08) | **3, first item** | Recorded, no training in stage 2 |

New risks that were found during stage 2 and are not fully solved. The limits are in the README.

| ID | Severity | Risk | Stage |
| --- | --- | --- | --- |
| SG-N1 | Medium | Hosts at described ports can send up to 50,000 small and 50,000 large packets/s together to one target, if each stays below its own limits or one confirms the packets of the other (Opus R8). If the target is behind a router port and the helper behind another one, this is possible for each pair. After a limit, up to 100 known users may still use these 50,000 (Opus S3-01) | 3 |
| SG-N2 | Medium | A flood from behind a router that changes its address every second arrives for up to six seconds before the way to the target is limited | 3 |
| SG-N3 | Medium | The controller handles about 400 new conversations per second in the lab. Above that, new connections behind the busiest port have to wait | 4d |
| SG-N5 | Medium | A flood in pulses of less than a second arrives with 6 to 44 % of its packets (Opus S3-10) | 3 |
| SG-N6 | Low | If two users behind different ports have the same address, refused packets of one (up to 10,000/s in the tests) are not stopped, because nobody can tell whose they are (Opus S3-07) | not planned, unique addresses solve it |
| SG-N7 | Low | A flood shorter than about three seconds can name the victim in the archive, if the victim has sent the first packet (Opus S3-13) | 4a, when incidents can be corrected |
| SG-N4 | Low | At shared ports without a list of cards, nobody can tell which of two users of the same card is the owner (Gemini F-02) | not planned, `macs` solves it |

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

## Stage 3: the model

**First item: SG-A1.** The present model adds nothing to the rule "below 128 bytes and more than 16,529 packets/s".
Everything else in this stage depends on it: the baseline for each comparison is this rule, not a guess.
*Done when* the same sessions have been rated by the rule and by each model, and the report says for each one how much
better or worse it is, also if the answer is "not better".

The training data (`TCP-SYNC DATASET.csv`) exists on the owner's computer: 6,234 rows with 84 columns, 3,554 of them
labelled DDOS and 2,679 Normal. The saved scaler has seen 6,233 rows, so it is most likely the data of the present
models. The script that trained them has not been found.

- A repeatable training and evaluation script, with splits by capture session instead of random rows.
- The same sessions for all four methods: rules, XGBoost, XGBoost with rules, and LSTM.
- A second test set with sessions recorded in the lab, because the columns of the data set are calculated in a different
  way than the live values. It is always reported separately.
- The rule "below 128 bytes and more than 16,529 packets/s" is the baseline. A model is worth its effort only if it
  is better (O2 F8, O3 F12, G2 F-08).
- The present model files stay unchanged. No new model is activated without the approval of the owner.
- The data set stays out of Git until its source and licence are known.

## Stage 4: operator features

Split into parts that are finished one by one:

- **4a** Incident work: state, assignment, notes, timeline, filters, CSV. Roles admin, analyst and viewer, checked by the
  server at the login of each area (G1 F-14). Audit log page. Buttons without a function are removed (G1 F-15).
- **4b** Modes: monitor, approval, automatic. Manual block and safe undo, both in the audit log.
- **4c** Metrics for Prometheus, a Grafana dashboard, health page.
- **4d** Real topology with link state, and the reason of each decision. The chart counts all flows, not only the 20
  fastest (G1 F-12.2, G2 F-13).
- **4e** Two-factor login, list of sessions, notifications, HTTPS setup, model versions.

## Stage 5: tests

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
| Topology from LLDP | Shown, but never used for a security decision | A host can forge LLDP packets. |

## Decisions for the owner

1. Where does the data set come from, and may it be used and published? Does the training script still exist? (stage 3)
2. *Decided on 23 December:* IPv6 becomes a setting, and it is not blocked by default. (stage 2)
3. What the present role "user" becomes. The plan is "viewer", because it can only read today. (stage 4a)

## Not planned

- Claims about production use. Hardware switches and real networks are not available for tests.
- Rewriting the Git history. The published password hashes stay a task for the owners of those accounts, see the
  [security review](docs/security/SECURITY_REVIEW.md).
