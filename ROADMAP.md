# Roadmap

The plan for branch `feature/platform-v2`. Reliability comes first, new features later. Every stage ends with tests, two
independent reviews and a local commit. The starting point is the tag `checkpoint-2026-12-23`.

| Stage | Content | State |
| --- | --- | --- |
| 1 | Protect the current version, plan | In review |
| 2 | Reliability and correct blocking | Planned |
| 3 | Model quality and benchmark | Planned |
| 4 | Operator features | Planned |
| 5 | End-to-end tests and CI | Planned, grows with every stage |
| 6 | Documents and the Turkish report | Planned |

## Stage 2: reliability

In this order, because each step uses the one before. The letters in brackets are findings of the stage 1 reviews
(G: Gemini, O: Opus) that were confirmed but need a design decision or the lab, so they were not fixed in stage 1.

1. **Know the ports.** A policy file says which switch port leads to a single host, a router or another switch.
   Most open problems come from guessing this. With it, a MAC address can be bound to its port, a host port can be
   closed after several floods from new MAC addresses, and a router may use many addresses.
   Closes: a copied identity by ARP (G F-02.1), changing MAC addresses (G F-05.1), changing between addresses that were
   prepared before (G F-02.3), gateways that are blocked (O L2), a switch that claims the ID of another one (G F-06).
2. **Finish the protection of the control channel.** Since stage 1 each port has a rate limit on the switch, and each
   network card a limit for new conversations. Open: ports that lead to another switch share one limit, a switch without
   meters has none, and the total number of rules is not limited (rest of O M3). The dashboard shows dropped packets.
3. **Know what a block does.** The barrier only proves that the switch has processed the rule. The statistics answers
   already contain the block rules and their counters, so no extra requests are needed.
   States: pending, installed, dropping (its packet counter grows), expired, failed, missing.
   *Done when* a lab run shows the dropped packets per incident, and a rule that is deleted by hand becomes "missing".
4. **Keep incidents on disk.** A SQLite file next to the controller, written only by the reporter thread. It is in the
   Python standard library, and the event ID already prevents doubles. Backoff with a limit, a maximum size, and a
   count of waiting and lost incidents in the dashboard. The backend database gets WAL mode, a limit for old rows, and
   does not lose audit entries while it is locked (G F-11).
   *Done when* incidents survive a killed controller and a backend that is away for longer than a test run, and the
   packet handler is not slower than before.
5. **Separate forwarding from security.** Monitor mode must not drop anything because of a security decision. Today the
   packet backlog and IPv6 are exceptions. IPv6 needs a decision, see [Decisions](#decisions-for-the-owner).
   *Done when* the same traffic arrives completely in monitor mode and with a plain learning switch.
6. **Block less, and find more.** Forwarding rules get the IP protocol, so that a UDP flood no longer blocks TCP between
   the same hosts, and large UDP packets cannot hide small TCP ones. The limits are given per link speed and service in
   the policy file, and also cover the sum of large packets to one target (G F-05.2, O M2).
   *Done when* DNS, backup, video and download profiles run in the lab, with the rate of wrong blocks written down.
7. **Run for a long time.** A soak test with reconnecting switches and services that stop, with memory and queue sizes
   recorded, and a health answer for each service.

## Stage 3: the model

The training data (`TCP-SYNC DATASET.csv`) exists on the owner's computer: 6,234 rows with 84 columns, 3,554 of them
labelled DDOS and 2,679 Normal. The saved scaler has seen 6,233 rows, so it is most likely the data of the present
models. The script that trained them has not been found.

- A repeatable training and evaluation script, with splits by capture session instead of random rows.
- The same sessions for all four methods: rules, XGBoost, XGBoost with rules, and LSTM.
- A second test set with sessions recorded in the lab, because the columns of the data set are calculated in a different
  way than the live values. It is always reported separately.
- The present model files stay unchanged. No new model is activated without the approval of the owner.
- The data set stays out of Git until its source and licence are known.

## Stage 4: operator features

Split into parts that are finished one by one:

- **4a** Incident work: state, assignment, notes, timeline, filters, CSV. Roles admin, analyst and viewer, checked by the
  server at the login of each area (G F-14). Audit log page. Buttons without a function are removed (G F-15).
- **4b** Modes: monitor, approval, automatic. Manual block and safe undo, both in the audit log.
- **4c** Metrics for Prometheus, a Grafana dashboard, health page.
- **4d** Real topology with link state, and the reason of each decision. The chart counts all flows, not only the 20
  fastest (G F-12.2).
- **4e** Two-factor login, list of sessions, notifications, HTTPS setup, model versions.

## Stage 5: tests

Besides the tests of each stage: a real mutual TLS connection, the controller with its real threads, the LSTM service
with TensorFlow, and starting all containers in the CI (G F-13).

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
2. IPv6: forward it without protection, or keep dropping it? The plan is a setting that forwards in monitor mode and
   drops in block mode, with a visible warning. (stage 2)
3. What the present role "user" becomes. The plan is "viewer", because it can only read today. (stage 4a)

## Not planned

- Claims about production use. Hardware switches and real networks are not available for tests.
- Rewriting the Git history. The published password hashes stay a task for the owners of those accounts, see the
  [security review](docs/security/SECURITY_REVIEW.md).
