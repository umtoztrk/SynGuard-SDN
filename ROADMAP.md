# Roadmap

The plan for branch `feature/platform-v2`. Reliability comes first, new features later. Every stage ends with tests, two
independent reviews and a local commit (in the third round of stage 1 only one, because the quota for Gemini was used up). The starting point is the tag `checkpoint-2026-12-23`.

| Stage | Content | State |
| --- | --- | --- |
| 1 | Protect the current version, plan | Done, accepted by the owner on 23 December 2026 |
| 2 | Reliability and correct blocking | In progress |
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
| SG-H1 | High | A flood that changes its MAC address or target IP address faster than it is measured gets through (O3 F1, G1 F-05.1, G2 F-02) | 2 | Open |
| SG-H2 | High | The detection is one threshold: up to 49,500 small packets/s from one host with three addresses, and floods of larger packets below 50,000/s, are not noticed (O3 F2, O2 F2, G1 F-05.2) | 2 (rules), 3 (model) | Open |
| SG-H3 | High | Many forged network cards, each slower than an honest client, get the client blocked (O2 F3) | 2 | Open |
| SG-H4 | High | A flood below 50,000/s can hide behind a fast download from the same server (G2 F-03) | 2 | Open |
| SG-M1 | Medium | A host that copies the MAC and IP address of another one gets the owner blocked for 60 s (O2 F5, O3 F6, G1 F-02.1) | 2 | Open |
| SG-M2 | Medium | Normal transfers above about 600 Mbit/s are blocked (O1 M2, O2 F9, O3 F11) | 2 | Open |
| SG-M3 | Medium | The number of rules on a switch and the size of the archives have no limit (O1 M3, O2 F16, O3 F8 and F14) | 2 | Open |
| SG-A1 | High | The model decides like one threshold: below 128 bytes and above 16,529 packets/s, in 400,000 of 400,000 random cases (O2 F8, O3 F12, G2 F-08) | **3, first item** | Recorded, no training in stage 2 |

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

In this order, because each step uses the one before. The letters in brackets are findings of the stage 1 reviews
(G: Gemini, O: Opus, 1 to 3: the round) that were confirmed but need a design decision or the lab, so they were not
fixed in stage 1.

1. **Know the ports.** A policy file says which switch port leads to a single host, a router or another switch.
   Most open problems come from guessing this. With it, a MAC address can be bound to its port, a host port can be
   closed after several floods from new MAC addresses, and a router may use many addresses.
   The port then becomes part of every measured rule and every block, instead of addresses that the sender chooses.
   After several floods from one port, the port itself is limited on its switch, and small packets are added up per port.
   Closes: a copied identity (G1 F-02.1, O2 F5, O3 F6 and F7), **changing addresses faster than they are measured**
   (O3 F1, G1 F-05.1, G2 F-02), many cards that get an
   honest client blocked (O2 F3), changing between addresses that were prepared before (G1 F-02.3), gateways that are
   blocked (O1 L2), a switch that claims the ID of another one (G1 F-06), hosts that move without a link change
   (O2 F6), VLANs (G2 F-06).
   *Done when* the attacks of these findings run in the lab, and the honest host keeps at least 95 % of its packets.
   A flood that changes its addresses arrives for at most 10 % of the time.
   The tests get a network of switches with real rule tables for this (O2 F14, O3 F13, G2 F-11).
2. **Finish the protection of the control channel.** Since stage 1 each port has a rate limit on the switch and a
   limit for new conversations. Open: a switch without meters has only the second one, and the total number of rules is
   not limited (rest of O1 M3, O2 F16, O3 F8). The dashboard shows dropped packets.
3. **Know what a block does.** The barrier only proves that the switch has processed the rule. The statistics answers
   already contain the block rules and their counters, so no extra requests are needed.
   States: pending, installed, dropping (its packet counter grows), expired, failed, missing.
   *Done when* a lab run shows the dropped packets per incident, and a rule that is deleted by hand becomes "missing".
4. **Keep incidents on disk.** A SQLite file next to the controller, written only by the reporter thread. It is in the
   Python standard library, and the event ID already prevents doubles. Backoff with a limit, a maximum size, and a
   count of waiting and lost incidents in the dashboard. The backend database gets WAL mode, a limit for old rows, and
   does not lose audit entries while it is locked (G1 F-11, G2 F-12, O3 F14).
   *Done when* incidents survive a killed controller and a backend that is away for longer than a test run, and the
   packet handler is not slower than before.
5. **Separate forwarding from security.** Monitor mode must not drop anything because of a security decision. Today the
   packet backlog and IPv6 are exceptions (O2 F10). IPv6 needs a decision, see [Decisions](#decisions-for-the-owner).
   *Done when* the same traffic arrives completely in monitor mode and with a plain learning switch.
6. **Block less, and find more.** Forwarding rules get the IP protocol, so that a UDP flood no longer blocks TCP between
   the same hosts, and large UDP packets cannot hide small TCP ones. The limits are given per link speed and service in
   the policy file, and also cover the sum of large packets to one target (G1 F-05.2, O1 M2, O2 F2 and F9,
   O3 F2 and F11). SYN
   packets need a counter of their own, so that they do not pass as the confirmations of a download (G2 F-03).
   OpenFlow 1.3 cannot match them, but Open vSwitch can.
   *Done when* DNS, backup, video and download profiles run in the lab, with the rate of wrong blocks written down.
7. **Run for a long time.** A soak test with reconnecting switches and services that stop, with memory and queue sizes
   recorded, and a health answer for each service.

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
