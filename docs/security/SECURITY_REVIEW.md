# Security review of the SynGuard dashboard

> **Upgrade note.** The scan results and findings below describe the December 17 review.
> The current controller uses one loopback OpenFlow listener by default and requires
> mutual TLS for remote switches. Prediction now requires a separate controller key.
> Problems found since then are listed under [Follow-up of 22 December](#follow-up-of-22-december).
> Legacy accounts can be locked during migration. Follow the [current recovery instructions](#upgrading-an-existing-installation)
> instead of logging in with the old default password.

**Date:** 17 December 2026 · **Compared:** `main` (098e967) and branch `security/hardening`
**Scope:** Node.js backend, React dashboard, FastAPI inference services, SDN controller, Docker files, CI workflow

Every test ran against a local copy on `localhost`. Nothing was run against a third party.

## Summary

The dashboard issued a login token but no endpoint ever checked it. An anonymous visitor
could create an admin account, post fake attacks, stop real incidents from being recorded,
and crash the server with a single request. A test with real Mininet traffic then showed that
the defence itself could be turned against the network: eight small packets were enough to cut
the web server off from everyone for good. All of this was demonstrated on the original version
and no longer works.

| Check | Before | After |
| --- | ---: | ---: |
| Anonymous attacks that succeed ([exploit-check.mjs](exploit-check.mjs)) | 16 of 16 | 0 of 16 |
| Same Mininet scenario: can normal hosts use the server? ([before](before/mininet-basic.txt), [after](after/mininet-basic.txt)) | no, permanently | yes |
| Automated tests | none | 71 backend, 34 controller and AI |
| npm audit, backend (critical / high / moderate / low) | 2 / 7 / 6 / 0 | 0 / 0 / 0 / 0 |
| npm audit, frontend (critical / high / moderate / low) | 2 / 11 / 5 / 1 | 0 / 0 / 0 / 0 |
| pip-audit, packages installed in the AI image | 0 | 0 |
| Semgrep findings (more than 540 rules) | 12 | 5, all explained below |
| ZAP baseline warning types (dashboard / backend / AI) | 7 / 5 / 9 | 5 / 3 / 9 |
| Ports open to the network | 3 | 0 by default |

**The scanners missed the worst problems.** Neither Semgrep nor the ZAP baseline reported the
missing authentication, the fake incidents, the socket takeover or the crash. These were found
by reading the code and proven with requests. The controller problems were invisible even when
reading; they appeared only with real traffic. A clean scan would not have meant a safe system.

**Three independent reviews found mistakes in the fixes themselves.** They are listed under
[Independent reviews](#independent-reviews) and are corrected.

## Findings

Severity reflects the effect on this application. "Manual" means found by reading the code.

| # | Severity | Finding | Found by | Fixed in |
| --- | --- | --- | --- | --- |
| 1 | Critical | User management works without logging in | Manual | ad5d2e0 |
| 2 | High | JWT signing key published in the source | Manual, SAST | 23bdcc1 |
| 3 | High | Default account `admin` / `admin123` | Manual | 5d47f61 |
| 4 | High | User database with password hashes in public git history | Manual | Action needed |
| 5 | High | Anyone can post fake detections | Manual | 8bdc8e7 |
| 6 | High | Open inference API makes the service key useless | Manual | fc70159 |
| 7 | High | Socket.IO trusts a user ID from the client | Manual | 84b0dcd |
| 8 | High | One anonymous login request stops the server | Manual | 7f0846d |
| 9 | High | Vite development server exposed to the network | Manual, dependency scan | 6468abe |
| 10 | High | Git history and secrets copied into the AI image | Manual | 37a9df9, 47cdb11 |
| 11 | Medium | Incidents readable without logging in | Manual | e0e4780 |
| 12 | Medium | Password change is open and trusts a username | Manual | a4564a0 |
| 13 | Medium | Unlimited password guessing | Manual | 703a706 |
| 14 | Medium | Every website may read responses (CORS) | Manual, DAST | 54fd62e |
| 15 | Medium | Dependencies with known vulnerabilities | Dependency scan | cbf0859 |
| 16 | Medium | Unsupported base images, builds ignore the lockfile | Manual | 1861614, 47cdb11 |
| 17 | Medium | No input validation | Manual | 7f0846d, b07eb18 |
| 18 | Low | Login reveals which usernames exist | Manual | 1dbe754 |
| 19 | Low | Misspelled package `brcypt` | Manual | d77f24e |
| 20 | Low | Stack traces, SQL errors and missing security headers | Manual, DAST | b2dd737, 6468abe, 37c87f3 |
| 21 | Low | Containers run as root | SAST | 1861614, 47cdb11, 6468abe |
| 22 | Low | Two simultaneous requests can delete the last admins | Manual | 9e2d1b6 |
| 23 | Low | CI actions can be changed by others, token not restricted | SAST | fcefa2e |
| 24 | Low | Dead code that would add `admin` / `admin` | Manual | c8d64f4 |
| 25 | High | The defence cuts off the attacked server and innocent hosts for good | Mininet | 99eb85c, 85ee99d, 49d97bd, a78ad79, 77add2a, ef098e2, 631891b |
| 26 | High | One flood from forged addresses ends the detection on a switch | Mininet, review | 5d2f1ab, 9719338, 3445952, c8bbd41, 13ba6c6, 7352e6f |
| 27 | High | The controller does not start with current os-ken versions | Mininet | c2fee08 |
| 28 | Medium | Floods with content and UDP floods are never detected | Review | d680063 |
| 29 | Medium | A stolen session survives a password change | Manual | 423bfdf, 176a168 |
| 30 | Low | No record of who added or deleted users | Manual | 79e0a18, 7c2a10f |
| 31 | Low | The dashboard shows invented numbers and hides its alerts | Manual, Mininet | 8f695a4, b415024, b5d528b, e807566 |
| 32 | Low | The LSTM service does not start and has no protections | Manual | c6806c4, c223c59 |

"Check" numbers below refer to [before/exploit-check.txt](before/exploit-check.txt) and
[after/exploit-check.txt](after/exploit-check.txt). Tests are in
[`synguard-dashboard/backend/test`](../../synguard-dashboard/backend/test).

### 1. User management works without logging in (Critical)
- **Impact:** `GET`, `POST` and `DELETE /api/users` were public. One request created an admin account.
- **Fix:** A middleware verifies the JWT (HS256 only) and loads the account from the database.
  Non-admins get 403. The role comes from the database, so a deleted user is locked out
  immediately. `GET /api/users/me` was added for the profile page of normal users.
- **Evidence:** Checks 1a-1c. Tests send eight kinds of bad token to every protected endpoint.

### 2. JWT signing key published in the source (High)
- **Impact:** Anyone who read the repository could sign their own admin token. This had no extra
  effect while tokens were never checked, but would have defeated fix 1.
- **Fix:** `JWT_SECRET` comes from the environment. The server does not start if it is missing,
  shorter than 32 characters, or equal to the published value.
- **Evidence:** Check 2 (forged token gets 401), startup tests.

### 3. Default account `admin` / `admin123` (High)
- **Impact:** Full access with a password that is in the public source and was printed to the log.
- **Fix:** `ADMIN_USERNAME` and `ADMIN_PASSWORD` create the first admin, only in an empty database.
- **Evidence:** Check 3, startup tests. In existing databases the old account is locked until it is
  recovered locally, see [Upgrading](#upgrading-an-existing-installation).

### 4. User database in public git history (High, action needed)
- **Impact:** The first commit (6cf13d8) contains `synguard-dashboard/backend/synguard.db` with the
  bcrypt hashes of two accounts. The file was later deleted, but the history is public and the
  repository has a fork. Weak passwords can be recovered from the hashes offline.
- **Fix:** Not possible in code. Treat both passwords as known and change them everywhere they were
  used. History was deliberately not rewritten, and rewriting would not reach existing copies.

### 5. Anyone can post fake detections (High)
- **Impact:** `POST /api/traffic-log` stored anything as an incident and raised a live alert, so an
  attacker could hide a real attack among fake ones.
- **Fix:** The callers are the two Python inference services, not people, so the endpoint requires
  `SERVICE_API_KEY` in the `X-Service-Key` header. It is compared in constant time. Both sides
  refuse to start without it.
- **Evidence:** Check 5b. Tests cover a missing key, a wrong key and an admin token instead of a key.

### 6. Open inference API makes the service key useless (High)
- **Impact:** `POST :8000/predict` has no login. The service forwards each result to the backend
  *with a valid key*, so reaching port 8000 was enough to create incidents despite fix 5.
- **Fix:** Port 8000 is published on `127.0.0.1` only. The SDN controller already uses that address.
- **Evidence:** Port lists in [before](before/containers.txt) and [after](after/containers.txt).

### 7. Socket.IO trusts a user ID from the client (High)
- **Impact:** Anyone could watch live alerts. The `admin-active` event accepted any ID. An ID that
  does not exist broke the foreign key of every later incident: the incident was lost **and** the
  unhandled error stopped the server.
- **Fix:** The token is verified in the handshake and the on-duty admin is taken from it. The client
  event no longer exists. Sockets close when the token expires or the account is deleted.
- **Evidence:** Checks 6a and 6b, [crash log](before/crash-log.txt), socket tests.

### 8. One anonymous login request stops the server (High)
- **Impact:** A login for an existing user without a password made bcrypt throw where nothing caught
  it, and the process ended. Repeating it kept the dashboard offline.
- **Fix:** Input is validated, and handlers are `async` so that Express 5 catches rejected promises.
- **Evidence:** Check 13, [crash log](before/crash-log.txt), test "login without a password".

### 9. Vite development server exposed to the network (High)
- **Impact:** The container ran `vite --host`. `npm audit` lists file read and remote code execution
  advisories for exposed development servers. These were not exploited in this review.
- **Fix:** The image builds static files and serves them with unprivileged nginx and a strict
  Content-Security-Policy.

### 10. Git history and secrets copied into the AI image (High)
- **Impact:** `COPY . .` without `.dockerignore` put `.git` into the image. It would also have
  included `db_data/` and the new `.env` file.
- **Fix:** `.dockerignore` files, and the AI image copies only the files it needs.
- **Evidence:** Image contents in [before](before/containers.txt) and [after](after/containers.txt).

### 11-14. Incidents, password change, guessing, CORS (Medium)
- **Incidents** need a login (check 5a).
- **Password change** needs a login and always applies to the user in the token. It previously
  confirmed or denied password guesses for any account (check 5c).
- **Rate limits:** 10 wrong passwords per account and address, 50 per address, in 15 minutes, on all
  three login routes (check 10). Password change is limited per account. Malformed requests are
  rejected before they are counted.
- **CORS** allows only `CORS_ORIGIN`, and `*` is refused at startup (check 4). Browsers do not apply
  CORS to WebSocket, so Socket.IO checks the `Origin` header as well.

### 15-17. Dependencies, images, validation (Medium)
- **Dependencies** were updated without major upgrades. See the table below for the four left.
- **Images:** Node.js 20 (end of life April 2026) became 24, Python 3.10 (October 2026) became 3.12.
  Builds now follow `package-lock.json` and `constraints.txt`. The old and new AI image gave identical
  results for 20,000 generated flows.
- **Validation:** usernames, roles, password length (12 characters to bcrypt's 72 bytes), IPv4 addresses
  and probabilities are checked. The XGBoost service rejects text that is not an IPv4 address (check 12).

### 18-24. Low severity
- **Login** gives the same message and does the same work for unknown users and wrong passwords (check 9).
- **`brcypt`** was an unused 2017 experiment, one typo away from `bcrypt`. No malicious behaviour was
  seen in its npm metadata, but its owner could have published anything into this project.
- **Errors** are logged on the server and no longer sent to the client (check 11).
- **Containers:** the main processes run as user 1000 and 101 instead of root.
- **Last admin:** the check and the delete are one SQL statement, tested with two parallel requests.
- **CI** runs the tests, has a read-only token, and pins actions to commits.
- **`db.js` and `simulation.js`** were not used anywhere and were deleted.

### 25. The defence cuts off the attacked server and innocent hosts for good (High)
- **Impact:** In the original version, eight small packets within 16 seconds made the web server
  unreachable for every host, and it stayed that way. No attack was needed, and any host could do it.
- **Causes**, each enough to block an innocent host:
  - The server answers a flood, and its answers look like an attack. The controller then blocked
    everything from the *server's* address.
  - Blocks never ended.
  - Every switch on the path counts the same flow. Their counters were subtracted from each other, which
    produced rates that never existed: 204 packets per second for a host that sent about 15.
  - The model rates single empty packets, less than one per second, as an attack with 75-100% probability.
- **Fix:** Only the attacking conversation is blocked, for 60 seconds. Rules name the MAC address, so a host
  that forges an address is told apart from its owner. If a flood with a forged address makes the server and
  the real owner send traffic to each other, this echo gets 5 seconds to stop by itself (changed later, see
  [Follow-up](#follow-up-of-22-december)). Counters are kept per switch and use the switch's own clock. Below 10 packets per second
  nothing is a flood.
- **Evidence:** [Before](before/mininet-basic.txt) and [after](after/mininet-basic.txt) with the same scenario, controller
  tests. In two runs of the final version only the attackers' conversations were blocked, and no other host
  lost the server at any time. Ten ordinary floods were blocked after 1.2 to 3.1 seconds. Four downloads at full
  speed, 160 parallel connections and 500 pings per second were not blocked.

### 26. One flood from forged addresses ends the detection on a switch (High)
- **Impact:** A 20 second flood from random addresses overloaded the controller. The switch lost its
  connection, came back, and was then removed from monitoring by the late end of the old connection.
  Every later attack on it went unnoticed until the controller was restarted.
- **Fix:** The current connection is never removed. The AI is asked in a separate thread, so a flood no
  longer holds up new connections. A host that uses more than 10 addresses within 10 seconds is
  blocked by its MAC address. A switch port may show 50 new MAC addresses in that time, further ones are
  ignored. Rules of finished connections are removed.
- **Evidence:** [Before](before/mininet-forged.txt) and [after](after/mininet-forged.txt), controller tests.

### 27. The controller does not start with current os-ken versions (High)
- **Impact:** os-ken 4 removed the `osken-manager` command that `start.sh` used. After a fresh install
  there was no detection at all.
- **Fix:** `python3 sdn_controller.py` starts the controller itself. Tested with os-ken 5.0.

### 28. Floods with content and UDP floods are never detected (Medium)
- **Impact:** The model only knows floods of empty packets. With 20 bytes of content, or as UDP, more than
  100,000 packets per second were allowed.
- **Fix:** More than 50,000 packets per second is always an attack. The fastest download in the lab reached
  21,000. Slower floods of this kind are still missed, see remaining risks.

### 29-32. Sessions, audit log, dashboard, LSTM service
- **Sessions:** a password change ends all other sessions and live connections of the account. Two changes
  at the same moment can no longer both succeed.
- **Audit log:** logins and account changes are stored with time, user and address. Admins read them at
  `GET /api/audit-log`; there is no page for it yet. Unknown usernames are not stored, because people
  sometimes type their password there.
- **Dashboard:** the chart drew random numbers, the gauge showed a random detection speed, and each normal
  packet removed the alert within milliseconds. All values are measured now, and an alert stays for 10 seconds.
- **LSTM service:** it loaded a model file that was never committed. It uses `production_model.keras` now, has
  the same input checks as the XGBoost service, and was tested with TensorFlow 2.22.

## Independent reviews

### First review

After the first round, a separate AI agent reviewed the branch without seeing this report first. It
could not get past the authentication, roles, service key or socket checks, but found the problems
below. Each one was reproduced by the reviewer, by the author, or by both before it was fixed.

| Severity | Problem | Origin | Fixed in |
| --- | --- | --- | --- |
| Medium | Malformed requests counted as failed logins. Ten locked one account and fifty locked everyone out for 15 minutes. A website the admin visits could send them. | First round | 7fc87b6, 485a754 |
| Medium | The server did not mention that an old database still accepts `admin123`. | `main` | 9af3a6a |
| Low | An IPv6 address may carry any text after a `%`, which allowed forged log lines. This report had claimed that such text was rejected. | First round | 8e7a3b6 |
| Low | An expired tab logged out a newer session in another tab. | First round | f5ef587 |
| Low | `JWT_SECRET` and `SERVICE_API_KEY` could be identical, so the AI service's key could sign admin tokens. | First round | d7a8e7b |
| Low | After a short database lock the live view never reconnected, and the raw SQLite error was sent to the client. | First round | a305f99 |
| Low | Startup problems were hidden: exit code 0 without a database, a failed first admin reported as created, invalid `PORT` and `CORS_ORIGIN` accepted. | Both | d6c90c8, fe38fea |
| Low | The dashboard no longer worked at `http://127.0.0.1:5173`. | First round | 6a09cf4 |
| Low | The database file was readable by other users of the host. | `main` | 082e5cf |
| Low | Eight protections had no test, and one broken protection would have made the tests hang. | First round | a949172, f07c8cd |

### Second review

Another AI agent reviewed everything added since then, again before reading this report. It found no way
past the login, role, session or service key checks. Its findings about the controller, the model and the
sessions are part of findings 25-29 above. These were mistakes in the second round:

| Severity | Problem | Fixed in |
| --- | --- | --- |
| Medium | With many rules, a switch answers in several messages, and the controller asked again after the first one. It worked on counters up to 22 seconds old, although commit 9719338 claims it cannot fall behind. | 3445952, c653505 |
| Low | If the browser left during a password change, other live connections of the account stayed open. | 176a168 |
| Medium | A host whose address was forged was cut off for a minute, although commit 85ee99d claims everyone else keeps their connection. The same wrong claim in c8bbd41 was found later, when the scenario was run again. | c8bbd41, 77add2a, ef098e2 |
| Low | After a block expired, the first measurement was averaged over the whole pause, so the attack ran longer each time. | 303f441 |

### Third review

Another AI agent reviewed the last changes to the controller, again before reading this report, and advised
against pushing them as they were.

| Severity | Problem | Fixed in |
| --- | --- | --- |
| High | The echo logic of 77add2a could take the real attack for an echo of the server's answers and ignore it, even in an ordinary flood. In one of ten test floods this took 12.9 seconds. | 631891b |
| Medium | Every forged MAC address was remembered for ever, and removing old notes made each packet about 20 times slower to handle. | 7352e6f |
| Low | Notes about installed rules were kept when a switch reconnected, although it may have lost the rules. | 7352e6f |

The reviewer tried to fix the first problem by comparing packet rates and found that rates cannot tell an
attack from an innocent host's reaction. The fix compares the MAC addresses of both sides instead.

### Do the tests notice a broken protection?

In a temporary copy, 103 protections were removed one at a time: 64 in the backend, 39 in the controller and
the XGBoost service. The tests failed for all 103. The reviews had found gaps with the same method, so
this list may still be incomplete.

## Follow-up of 22 December

A review of the findings report and seven AI agents that tried to refute it found the problems below. Two more
agents then attacked the fixes themselves. They found the second MAC address, the accused server, and several mistakes
in the fixes, which are corrected. Each problem was reproduced before it was fixed. "Tests" are `tests/` and `synguard-dashboard/*/test`.

| Severity | Problem | Fix |
| --- | --- | --- |
| High | **The defence could be turned against any host.** About 11 packets with the MAC address of the server and random IP addresses had the server blocked for 60 seconds. | The block names the switch port of the forger. The addresses a host has used before (at most 10, the first one always) keep working. That protects it between switches, where both share a port. What the forger taught the switches is forgotten. |
| High | **An attack could hide.** The dashboard ignored everything with the source 10.0.0.2, so a flood with that address was blocked but raised no alert and left no incident. | No address is exempt. The controller notes who opened a conversation, and the answers of a victim are stored as "Reply to a Flood". |
| High | **A second MAC address hid a flood.** A short burst from it, with the same source address, made the real flood look like an echo, and echoes were never blocked. With a new address every 4 seconds everything reached the target. | An echo must be explained by a flood that is at least half as fast and comes from another port, for at most 2.5 seconds and five times per minute. A host that has just been blocked may not use a new IP address. |
| High | **Ordinary SYN packets hid a flood.** Up to 70 bytes counted as "empty", but a SYN with its usual options has 74. A few large packets had the same effect. | The limit is 128 bytes. Small packets to one target are also added up over all senders, except the confirmations of downloads. |
| High | **Incidents were confirmed but not stored.** While the database was locked, the backend answered 200 and lost the row. Waiting for the result was not enough: SQLite rolled back rows it had reported as written. | One statement at a time and one per report, 200 only after all are stored, and the controller sends an incident again under the same ID until then. |
| Medium | **The server was blocked and accused instead of the attacker**, if the flood carried content: the model does not know such floods, but it takes the answers of the server for one. | Whoever causes many small answers is the attacker. |
| Medium | **A block was never checked.** A switch with a full table refused it, and the dashboard still showed success. | Each block is followed by a barrier request. The dashboard shows pending, confirmed or failed. |
| Medium | **Without the AI service there was no protection and no warning.** | The controller applies the fixed limit itself. The page shows that the AI does not work, or that no reports arrive. |
| Medium | **One host could delay the detection for everyone.** Traffic to 500 addresses raised it from 1 to 14 seconds, because each flow needed its own request. | One request per switch, with up to 500 flows. |
| Medium | **Half an answer of a switch ended its monitoring** until it reconnected. | Parts are matched by transaction ID and given up after 10 seconds. |
| Medium | **Silence looked healthy.** The page always showed "System Online" and 2%. | The controller reports every 2 seconds. Without reports the page shows "UNKNOWN". |
| Medium | **A logout did not end the session.** A copied token stayed valid for 8 hours. | `POST /api/logout` ends it on the server and closes all tabs. |
| Medium | **The lab web server handed out `.env`**, because it ran in the repository folder. | It serves an empty folder of its own. |
| Low | The switches of `start.sh` accepted OpenFlow commands on ports 6654 to 6660 without a login. | `--nolistenport` |
| Low | Without Docker the backend listened on all interfaces. | `LISTEN_ADDRESS`, default `127.0.0.1` |
| Low | The LSTM service kept measurements of finished connections and loaded any `scaler.pkl`. | They expire after 30 seconds. The file is checked against its SHA-256. |

**Evidence:** [mininet-misuse.txt](after/mininet-misuse.txt) shows the attacks of the first two rows on real Open
vSwitch switches, together with the incidents that were stored. The other rows are covered by tests. In a copy, 34 of the new protections were
removed one at a time, and the tests failed for all of them.

### Review of 23 December

Two models reviewed the version `checkpoint-2026-12-23` independently of each other: Claude Opus 5.6 and Gemini
Carbon. Each finding was checked with own tests before it was accepted.

**First round**

| Severity | Problem | Found by | State |
| --- | --- | --- | --- |
| Critical | **One TCP packet stopped the controller.** The packet parser of OS-Ken never ends if a TCP option has the length 0. Present since the first version, also in monitor mode. | Opus | Fixed: only the Ethernet, VLAN, ARP and IPv4 headers are read. |
| High | **Packets without a rule kept the controller busy**: broadcasts, unknown targets, IPv6, and thousands of new conversations. Every switch passed them on, and nothing was reported. | Both | Fixed: limited on the switch for each port, and in the controller for each network card, and reported. IPv6 is dropped by the switch. |
| High | **The longer blocks of echoes could cut off an innocent host.** One forged burst per minute was enough for 375 of 402 seconds. Caused by the fixes of 22 December. | Gemini | Fixed, see the echo row above. |
| High | **A client could be blocked instead of the attacker**, if the attacker used several IP addresses, or while the client was uploading. | Gemini | Fixed: the addresses of one network card are added up, and impersonators are looked for first. |
| Medium | One forged packet made the server look like the attacker. | Opus | Fixed |
| Medium | A forger that was seen before the owner of a MAC address could still cut it off. ARP was not checked. | Gemini | Fixed |
| Medium | Late incidents were in the wrong order. A confirmed block went back to "pending". A reconnected switch was shown as delayed. The model was named for decisions of fixed limits. | Gemini | Fixed |

The lab showed more than the reviews. The first correction of the second row only ignored the extra packets in the
controller. They still filled the connection to the switch (about 4.7 MB), and thousands of rules kept the controller busy
with reading their counters. These are the times for the first packet between hosts that had not talked before, while h4
attacked for 10 seconds:

| Attack of h4 | Version | Hosts on other switches | Host on the switch of h4 |
| --- | --- | --- | --- |
| Packets to a host that does not exist | First correction | Up to 506 ms | No answer until 8 s after the attack |
| | Limit on the switch | Up to 503 ms | No answer at 3 s, then up to 627 ms |
| | Final version: 500 instead of 2,000 in 10 seconds, counted once per port | Up to 211 ms | Up to 39 ms |
| A new IP address with every packet | Limit on the switch | Mostly no answer until 21 s after the attack | No answer until 21 s after the attack |
| | Final version: also a limit for new conversations | Up to 52 ms | Up to 17 ms |

**Second round**, after these fixes. The first two problems were caused by them.

| Severity | Problem | Found by | State |
| --- | --- | --- | --- |
| High | **A flood passed as an "echo"** of a few packets that the attacker sent with a second network card address, without an alert (222 of 300 seconds). | Opus | Fixed: an excuse must come from another port. The same attack now gets through for 31 of 300 seconds, as much as without the trick. |
| High | **An attacker could use up the limit of another host** for new conversations, because switches share a port. Of 360 conversations of the host, none arrived. | Opus | Fixed: counted only at the port where a packet enters the network. All 360 arrive. |
| High | **A flood from two or more forged cards** got the owner of the address and the server blocked, and the attacker went free. | Gemini | Fixed: whoever uses the address of another host is looked for first, and all of them count together. |
| High | **Rules to a forger stayed** although the real host was heard again. | Both | Fixed for new conversations. One packet can still redirect them until the host is heard. |
| High | Many forged cards on one port bypassed all limits for one card (30,000 rules without an event). | Both | Fixed for the load on the controller. Floods that change the card stay possible, see [Remaining risks](#remaining-risks). |
| High | Many forged cards, each slower than an honest client, get the client blocked. | Opus | **Open**, needs ports with a known role |
| High | Floods of larger packets below 50,000 per second are not seen, also if there are several at the same time. | Both | Open, known since 22 December. Small packets to several addresses of one target are now added up. |
| High | A flood below 50,000 packets per second can hide behind a fast download from the same server. | Gemini | **Open**, needs a separate counter for SYN packets |
| Medium | A host that copies both addresses of another one gets it blocked. | Opus | **Open**, needs ports with a known role |
| Medium | A server that had answered a flood could not use a second address for a minute. A longer block could be replaced by a shorter one. A refused measurement took an incident with it. Multicast was cut. | Both | Fixed |
| Low | A sender with a broadcast address received all broadcasts (found while checking). An invalid length in the IPv4 header skipped the address check. The port of the switch itself got an invalid meter. | Both | Fixed |

One claim could not be confirmed: lost updates or errors when several threads use the same notes. A test with four
threads, attacks and reconnects shows none.

**Third round**, by Claude Opus 5.6 only. The first three problems were caused by the fixes before. The fixes of this
round were tested, but not reviewed again.

| Severity | Problem | State |
| --- | --- | --- |
| Medium | About 1.5 ARP packets per second with the MAC address of a host that is new to the network locked it out behind the next switch (1,200 of 4,000 packets lost). | Fixed: addresses and new hosts are counted only where a packet enters the network. |
| Medium | After a switch had lost its rules, only 300 conversations per 10 seconds came back. | Fixed: conversations that another switch still has a rule for do not count. |
| Medium | Whoever repeated a broadcast of a host on another switch got around the limit (all of 27,000 passed on), and the wrong port was reported. | Fixed: 1,515 are passed on, and the right port is reported. |
| Medium | 50 forged MAC addresses on one port kept new hosts out behind other switches (0 of 60 requests arrived). | Fixed: 60 of 60 arrive. |
| Medium | The note about who had started a conversation could be pushed out. A flood with content was then found on the server instead of the attacker. | Fixed |
| High | **Changing the MAC address, or the attacked IP address, every second** gets half of a flood through, three times per second all of it. | **Open.** The most important task of stage 2 in the [roadmap](../../ROADMAP.md). |
| High | The model decides like one limit, so 49,500 small packets per second from one host with three addresses are not noticed. | **Open** (stages 2 and 3) |
| Medium | Two ARP packets per second redirect the new conversations of a host without a report. The number of rules has no upper limit. The archive grows without an end. | **Open** (stage 2) |

**Evidence:** [mininet-control.txt](after/mininet-control.txt) for the attacks on the controller,
[mininet-misuse.txt](after/mininet-misuse.txt) and [mininet-hide.txt](after/mininet-hide.txt) for the forged addresses,
and controller tests for every row that is fixed. The numbers of seconds, packets and conversations in the second and
third round come from simulated switches, which the reviewers wrote. In a copy, 74 of the new protections were removed
one at a time, and the tests failed for all of them.

**Still open:** the accuracy of the model needs independent data (see [Remaining risks](#remaining-risks)). The LSTM
service was tested without TensorFlow, which is replaced in its tests. Hardware switches were not tested.

## Stage 2

The subject was reliability and correct blocking, see [ROADMAP.md](../../ROADMAP.md#stage-2-reliability). Two models
reviewed the first two versions independently of each other: Claude Opus 5.6 (effort "extra high", in a session of its own)
and Gemini 4 Carbon High (read-only). The third round was done by Opus only, see there. They got only code, tests and
documents, without the Git history, models, data, keys, databases and the results of earlier reviews. Each finding was
reproduced with own tests before it was accepted. O and G in the tables are Opus and Gemini.

### First round

Version b349ab3. Opus reported 26 findings and Gemini 14.

| Severity | Found by | Problem | Fix |
| --- | --- | --- | --- |
| Critical | O (S2-01) | If the victim had sent the first packet, for example a ping, its answers counted as the flood. The flood passed, and the victim was blocked. | The decision about described ports is new, see `described.py`: who causes whose packets, who was first (by network card, not by address), and whose address is used by somebody else. If it is not certain, only the way between these two is blocked, and whoever falls silent is released. |
| High | O (S2-06), G (F-02) | A flood with the address of somebody else got the owner of the address blocked. | A victim is recognised at the switch of the target, where all senders are visible, and never blocked. |
| High | O (S2-02) | Pulling the cable and a new network card address ended the limit of a port. | The limit matches the port only, in a table of its own. |
| High | O (S2-03), G (F-04) | Large packets, other protocols, and many targets behind a router were never added up. | They are added up per sender and target. |
| High | G (F-03), partly O (S2-16) | Floods could hide behind a download. | The refusals of the server and the connection attempts are counted. One way is left, see [remaining risks](#remaining-risks). |
| High | O (S2-13), G (F-01) | A service of the policy trusted every address, and its server could be blocked. | The limit holds for one sender, whatever addresses it uses, and only for clients with their own address. |
| High | O (S2-04, S2-05) | Random network cards at a shared port filled the memory, the rules and the archive. | The limit for new cards comes first, at most 20 rules for cards per port, and one rule if the cards are listed. |
| High | O (S2-07, S2-08), G (F-09) | After pulling a cable, a device could be locked out for eleven minutes. A phone that changed the access point lost the network for 60 seconds. | Late counters teach nothing new. A card may change between shared ports within three seconds, if the old port is silent. |
| High | G (F-05), O (S2-26, theoretical) | Several threads changed the same lists. | Copies before each loop, and numbers that are used already are not taken again. |
| Medium | O (S2-09, S2-17) | Gateways with a virtual address, and NAT with many short connections, looked like attackers. | Answers count per place and not per card. Answered connections behind a router are allowed up to 50,000 packets/s. |
| Medium | O (S2-10, S2-11) | At router and shared ports, an innocent user was named, or limited together with the attacker. | If no flow explains the packets, nobody is named. Known users are exempt from a limit. |
| Medium | O (S2-12) | A late evaluation changed the decisions. | Everything is compared with the time at which the counters arrived. |
| Medium | O (S2-14), G (F-06) | One value that the backend did not accept, such as a policy file with "ğ" in its name, stopped all incidents. | Such a value is left out and named in the dashboard. |
| Medium | O (S2-15), G (F-08) | The lab script did not copy the new modules. | It copies all of them. |
| Medium | O (S2-18) | `IPV6=drop` after `IPV6=limit` had no reliable effect. | The rules of the old setting are deleted first. |
| Medium | O (S2-19) | The emulator was too polite. | Hosts answer like Linux, the order of the switches and senders is random, counters can be late. |
| Medium | G (F-07, F-10) | Meter numbers could collide. Without the action NORMAL, devices could not move in monitor mode. | Both fixed. |
| Low | O (S2-20 to S2-25), G (F-11, F-12, F-14) | No meters, no AI service, counts after a disk problem, blocks of lost switches, fast IPv6 downloads, a list that only grew, deleted card rules, packets with two VLAN tags. | All fixed. Two VLAN tags are not supported, which is in the README. |

### Second round

Version c7abd89. Opus reported 20 findings (R1 to R20) and Gemini 19 (F-01 to F-19). Opus also wrote a search with random
networks. The author's own tests, made while checking these findings, showed that R2 was worse than described: one
host with a download could get another one blocked that uploads to the same server.

| Severity | Found by | Problem | Fix |
| --- | --- | --- | --- |
| High | Opus R1 | An attacker sent the opposite direction itself. So it looked like a victim, and its block was removed again and again. | A block is removed at most once a minute, and never because of packets from the same port. |
| High | Opus R2, Gemini F-05, author | Refusals (RST) are counted for a whole port. They were charged to others, or hidden among others. | A counter for one conversation before anybody is blamed. |
| High | Opus R3 | A service that sends several packets for each forged question got its own port limited. | Only a sender that was the first and gets nothing back is certain. Everybody else is only blocked towards one host. The sender of the questions is found and blocked. |
| High | Opus R4, R5 | If many conversations share one rule, large packets had no limit, and normal downloads looked unanswered. | Shared rules count as answers, and unanswered packets through them have the same limits. |
| High | Opus R6, R7, Gemini F-06 | Large packets from many addresses, to groups, to many targets behind a router and over many protocols were not added up. | They are. |
| High | Gemini F-01, F-02, F-03 | The first packet of a helper hid a crowd. The last access point could take a phone back for 20 minutes. One forged packet took the rights of a service client. | Another card at the same port counts as the same sender. The old place loses its right after a minute. Rights depend on who has used an address first, and routers are trusted. |
| High | Gemini F-04 | In monitor mode, a switch without the action NORMAL sent packets to everybody, or lost the first ones. | The cookie of the rule tells whether the switch has forwarded a packet. |
| Medium | Opus R8, R9, R10 | Two hosts together, the last answers of a server, and fast honest clients among slower attackers were judged wrongly. | Strangers are looked at first, answers are remembered for some seconds, and the port whose rate has grown the most is stopped first. |
| Medium | Opus R11, R12, R13 | Video for many viewers, servers with two network cards, and receivers whose switch is away were blocked. | Asked traffic is no flood. Ports can name a common device. The own switch counts if the other one cannot. |
| Medium | Opus R14, R15 | Interrupting the link hid a flood. The effort grew with the square of the cards. | The rules of the unplugged host keep their counters. Sums per place. |
| Medium | Gemini F-07 to F-12 | Exceptions ended before their block. Released victims stayed on the live page. Without meters, known users were cut off. Incidents were stored before they had a state. Groups filled the table. Connection attempts passed as an echo. | All fixed. |
| Low | Opus R16 to R20, Gemini F-14 to F-19 | Limits that normal traffic renewed, replaced devices, the queue file after a problem, wrong states after a restart, documents, gaps in the tests. | All fixed. |
| - | Gemini F-13 | The model is one threshold. | Known (SG-A1), first item of stage 3. |

### Third round

Version 4c66d88. Opus reported 16 findings (S3-01 to S3-16) and proved 15 of them with scripts. **There is no result of
Gemini**: Carbon High stopped after 386 seconds without a text, because the quota was used up, and Neon Medium shares this
quota. The owner then decided that Opus reviews the rest, so a new Opus session reviewed the corrections, see below.

| Severity | Problem | Fix |
| --- | --- | --- |
| High | S3-01: Flooders that had been quiet for ten seconds were "known users", so the limit made for them did not hold them. | Whoever is a part of the flood is no known user. What is left are at most 50,000 packets/s of real known users. |
| High | S3-02: One forged question for each hundred packets made a flood look like an answer. Such floods were in no sum and in no incident. | Small packets need half as many questions. Large ones of a "victim" count in the sums. |
| High | S3-03: An exception stayed on the switch for 11 minutes, and later limits did not know it. | It ends with its limit. Whoever is exempt from one limit is judged as usual. |
| High | S3-04: A hundred conversations with some refusals used up all exact counters. | Flows above 50,000 packets/s always get one. |
| High | S3-05: A flood just below the limit became "usual" after some seconds, and the next honest client was stopped. | The strongest ports come first, and "usual" follows within minutes, not seconds. |
| Medium | S3-06: The owner of an address was taken for the stranger, if the target had learned the network card of the attacker for it. | The first card that has used an address as its own is the owner. |
| Medium | S3-07: Neighbours at one shared port, and all routers, were one sender. | Each card at a shared port is judged alone. Refused packets of a neighbour do not count against a client, see the limits in the README. |
| Medium | S3-08: If switches were measured less often than every three seconds, many rules never worked. | The time within which measurements belong together grows with the time between them, and the dashboard says so. |
| Medium | S3-09, S3-10, S3-11, S3-12: New addresses every second, pulses, many answered conversations with larger packets, and two targets at a time stayed below the limits. | Patience belongs to the port, is given only three times within ten minutes, the fixed limit is for the sum of a sender, and a second limit for connection attempts covers all targets. |
| Low | S3-14, S3-15: A reconnect could fail half way. Television for many viewers limited its server. | Copies before each loop. Only the way to the groups is limited. |
| Low | S3-13, S3-16: Very short floods can name the victim in the archive. The README promised too much. | Described in the README, with the new limits. |

Opus also searched with random networks. The same search with the corrected version: in 1,040 networks with an attacker who
mostly uses the address of a client, honest users lost packets in 8 (13 before the corrections), mostly for a few seconds. In
1,040 networks without an attacker, only those with switches that cannot count TCP flags, and transfers above 50,000 packets
per second, had losses. That limit is in the README. (Transfers of one or two seconds are 4 to 6 % short in five more networks,
in both versions and without an incident, because the emulator works in steps.) The most difficult networks are now a part of the tests.

#### Review of the corrections

Version 8a15f9d, by another Opus session that knew neither the earlier findings nor that these were corrections of them.
It replaces the missing third review of Gemini. It reported six findings (C1 to C6, F1 to F6 in its report). All of them
were side effects of the corrections above, and all were reproduced in the same way.

| Severity | Problem | Fix |
| --- | --- | --- |
| High | C1: A helper that sent packets with the address of the server to the attacker, and a few with the address of the attacker to the server, hid a flood completely: no block and no alarm. | The packets that make a flood look like an answer are examined in any case. Already half of the number that is enough for this makes the helper suspicious. |
| High | C2: If nobody knew the owner of an address, for example behind a router, its user was taken for the forger. Three such blocks limited the whole port of a server. | Only an address with a known owner proves that somebody else is a forger, and nobody who gets answers from the target is one. |
| Medium | C3: Whoever had used an address first was its owner, also an attacker with one ARP packet. The refused packets of the attacker were then charged to the real user. | The same rule: the target answers the real user. |
| Medium | C4: A server with two network cards at a `shared` port was blocked above 33,000 packets/s, without an attacker. | For answers, the same port is enough. Only in judgements, each card is somebody else. |
| Low | C5: If a switch refused only the meter of a limit, the known users lost their exceptions. | They are sent again. |
| Low | C6: The chart showed DROP for slow members of a flood that were not blocked. | They have a mark of their own. |

While checking these findings, the author found more ways of the same kind, and two of them were open in the older versions as
well: decoys below 200 packets/s, and attackers that got a few real answers. Both made the attacker a "victim" for ever, so
that several pairs together had no limit. They are closed. A new random search with one or two pairs of cooperating
attackers compares the versions in the same 1,680 networks (4c66d88 is the version of the third round):

| Version | Honest users lost packets in | A flood stayed above the limits in |
| --- | --- | --- |
| 4c66d88 | 1 | 9 |
| 8a15f9d (reviewed) | 12 | 18 |
| corrected | 0 | 3 |

The three remaining floods, and five in 2,880 more networks, are cases of SG-N1 in the [roadmap](../../ROADMAP.md#risk-register) or are
stopped after some more measurements. With attackers that also exchange real answers, honest users lost packets in 1 of 960 more networks.
**The corrections of C1 to C6 have not been reviewed by anybody else**, because three rounds are the limit for each stage.

### Measurements

In the isolated Mininet lab with Open vSwitch 3.5 and real traffic. "Before" is the end of stage 1 (7f607a9), "after" the end of
stage 2 (f4d28ad), with the scenarios of [scenario.py](mininet/scenario.py). The outputs are in [stage2/](stage2/). Speeds depend on
the computer and differ by some 30 % between two runs.

| What | Before | After |
| --- | --- | --- |
| Flood that changes its target every 0.3 s: seconds of 9 that arrive | 7.5 | 1.0 |
| The same with its network card | 7.1 | 0.0 |
| 48,000 packets/s from three addresses | 8.4 | 0.7 |
| 5,000 connection attempts/s | 9.0 | 0.9 |
| 48,000 packets/s from 40 network cards | 1.1, with 19 blocks | 0.0, with one |
| Somebody copies MAC and IP address of a client: its questions that are answered | 6.3 % | 100 % |
| Fast upload without an attack | 318 Mbit/s, cut off for 14 s | 4,127 Mbit/s, longest pause 0.01 s |
| Fast download without an attack, through five switches | 184 Mbit/s, cut off for 14 s | 2,494 Mbit/s, 0.01 s |
| Download while somebody behind the same address floods | 230 Mbit/s, cut off for 19 s | 3,618 Mbit/s, 0.01 s |
| Questions of the others behind this address | 5.7 % answered | 100 % |
| 8,000 DNS questions/s of one client | 100 % | 99.7 % |
| IPv6 questions | 0 % | 100 % |
| Monitor mode: packets of a flood that arrive (342,99x sent) | 323,094, IPv6 0 %, 7 rules that drop | 343,363, IPv6 100 %, no rule that drops. Without any controller: 343,369 |
| Two attackers together (C1): seconds of 15 that arrive | 15.0 in 8a15f9d | 4.7 |
| User whose address two attackers use (C2) | 27.2 % answered in 8a15f9d | 100 % |

- A block that was deleted by hand was back after one second.
- Backend stopped, controller ended with `kill -9`, AI service stopped: no incident lost, none doubled. With a full disk, 703 of
  703 incidents were delivered.
- While h4 sent 4.3 and 4.5 million packets against the controller itself, the first packet between two other hosts took 1 to 20 ms.
- 15 minutes with 203 attacks, 34 reconnects of switches, 20 unplugged cables, the backend stopped 12 times and the AI service 11 times: the memory of
  the controller stayed between 84 and 88 MB from the fourth minute on, 24 threads, no incident lost. One client asked 100 questions per second, and 99.4 %
  were answered. 5.5 of the missing 5.8 seconds are those in which the test itself had removed the controller from the switch of this client:
  Open vSwitch then deletes all rules.

## Stage 2.5

The subject was reliability, performance and architecture, see [ROADMAP.md](../../ROADMAP.md#stage-25-reliability-performance-architecture),
which also has a table of all open risks with their causes. By decision of the owner, no other model reviewed this stage, and no
other agent worked on it. The changes were checked by their author, with tests, random networks and the lab.

### What was found

| Finding | How it was found | Now |
| --- | --- | --- |
| A server that answers questions with a forged sender was itself seen as the attacker, and the client whose address was used stayed blocked for up to 23 s | Random networks (seeds 58097 and 53051) | Corrected. About 2 s |
| The controller read the same rules again every second, see [performance](performance/README.md) | Profile | Corrected |
| Between two answers of a switch, one port could get 6,604 rules instead of 5,000. The faster controller made this visible | Benchmark | Corrected, at most 5,053 in the tests |
| After an unexpected error, the evaluation tried again at once, as often as it could | Reading | Waits half a second |
| 1 MB for a slow switch had to be sent within one time limit | Reading | Sent in pieces of 16 KB |
| The new memory for rules that have been read forgot them only after 50,000 others | First run of the endurance test: the memory rose from 55 to 104 MB in 60 minutes | They are forgotten after two minutes |
| A busy controller applied packets of a connection that had ended to the present one. The switch then lost the limits of its ports until the next reconnect | Endurance test with more attacks | Such packets are ignored |
| A rule that named a lost meter was taken as a sign that the switch supports no meters. Limits then became complete blocks | The same | The refused message tells the difference |

### The seven protections that no test had noticed

At the end of stage 2, 7 of 47 protections could be removed without a failing test. Another protection was assumed to cover each of them. For four this is true.
For the other three it is not, or only sometimes:

- "Members of a limit that has been reached go on": without it, the archive gets the same incident twice.
- "A neighbour behind another router is no excuse": the other protection covers it only for three excuses in ten minutes.
- "A stranger at the same port": without it, other clients get only 70 % of their answers.

Each of the seven now has a test in which nothing else can cover it. Removing any of them makes a test fail (7 of 7).

### Honest users

| What | Result |
| --- | --- |
| 1,040 random networks in which attackers mostly use the address of a client | 6 with losses of an honest user (8 before). Five of them for 3 to 9 s, in floods of forged SYN-ACK packets. One is a client above the 16,500 packets per second of the README |
| 1,680 random networks with attackers that work together | No losses. 3 floods got through (SG-N1) |
| 500 random networks without a policy and without an attack | No losses |
| 800 without a policy and with attackers | 11 with losses (SG-H1, SG-H3, SG-M1) |
| Fast upload and download, video, 8,000 DNS questions/s, IPv6 at the same time, in the lab | 4,038 and 2,422 Mbit/s, longest pause 0.01 s, 99.6 % and 100 % answered |
| Download from behind a router while others there flood | 3,396 and 3,584 Mbit/s, longest pause 0.01 s, others 100 % |

### When something fails

One client asks the server 200 questions per second while somebody else attacks ([scenario `recover`](mininet/scenario.py)):

| What fails | Answered |
| --- | ---: |
| Controller ended with `kill -9`, starts again after 3 s | 100 % |
| The switch of the client has no controller for 3 s | 100 % |
| The cable of another host is pulled for a second | 100 % |
| The cable of the client itself is pulled for a second | 83.9 % of 12 s. With the same switches and no policy 92.9 % |

The last difference is not a longer interruption. The connection is back at the same moment. But the client then sends some 170 waiting packets
at once, and the controller passes on only the first 20 of a flow until its rule exists. This limit protects it against floods, so it stays.

### Endurance

60 minutes with real traffic in Open vSwitch: eleven kinds of attacks from random hosts, switches that lose their controller, unplugged cables,
and the backend stopped and the AI service killed once in about 85 seconds. One client asks 100 questions per second all the time.

| | First run (129ab70) | Second run (5b8e2a0) | Beside it, with an attack every 1.9 s (5b8e2a0) |
| --- | ---: | ---: | ---: |
| Attacks, switches taken away | 817, 136 | 816, 136 | 1,881, 314 |
| Memory of the controller after 0, 5, 20, 40, 60 minutes | 55, 69, 82, 95, 103 MB | 56, 70, 73, 78, 78 MB | 52, 66, 74, 95, 103 MB |
| Rise in the last 20 minutes | 0.44 MB per minute | 0.01 | 0.15 |
| Threads | 22 | 22 | 23, for a while up to 34 |
| Incidents stored, lost | 738, 0 | 761, 0 | 985, 0 |
| Questions answered | 99.11 % | 99.11 % | 97.09 % |

- **The first run failed:** the memory never stopped rising. One reason was the new memory for rules that have been read, see above. The second run is flat from
  minute 40 on. The backend used 30 MB, the AI service 128 MB.
- In the second run, all 3,189 missing answers belong to the seconds after the test itself had taken the controller away from the switch of this client (22 times). Open vSwitch then
  deletes all rules and meters.
- **The run with more attacks showed another mistake.** For 13 minutes the controller used a whole processor, and 607 answers were missing that the test did not cause.
  The computer itself was slower at that time: the other lab needed twice its usual CPU time in the same minutes. The slow controller then still read packets of connections that had ended,
  and sent the limits of the ports to the old connection. So the switch had no limits, and floods reached the controller. This is corrected in 9b6209f.
- **The correction was tested in another way, not with one more hour:** the controller got an eighth of a processor, 131 attacks and 43 reconnects in 150 seconds. Before, up to 11 of
  15 port limits were missing on the switches for more than a minute, and 703 answers were missing without a cause in the test. After it, no limit was missing for long, and no such answer was missing
  ([before](stage2.5/overload-before.txt), [after](stage2.5/overload-after.txt)).

### Other results

The scenarios of stage 2 have the same results as before, see [stage2.5/](stage2.5/): only attackers are blocked, all seven incidents of an outage arrive once,
with a full disk 703 of 703, and in monitor mode 343,331 packets of a flood arrive, compared with 343,357 without a controller.

## Stage 3B: telemetry

- **New, fixed: in monitor mode a flood kept the controller busy for minutes.** A switch sent a copy of every packet without a rule. A flood
  sent them faster than the controller could read, so the rule that ends the copies came late, and more copies followed. With a new flood
  every four seconds, the code before stage 3B used a whole processor, and went on for more than a minute after the last one (75 s of processor
  time in that minute). In a recording, a switch was not measured for 69 seconds. Now the switch limits the copies to 500 per second with the
  meter that OpenFlow has for the controller. Forwarded packets do not pass this meter: in the lab 100 % of them arrived. In the same test the
  controller used 0 s in the minute after the floods. Without monitor mode nothing has changed, meters had limited these packets already.
  Two earlier attempts of mine were not good enough. The second one stopped the copies of a link for ten seconds, which hid the answers to
  streams that had just started, so the first recording of the pilot was discarded.
- **Limited since 061a728: a flood with a new random MAC address in every packet filled the memory of Open vSwitch, in both modes.** The rules look at
  the sending network card, so the switch keeps one flow in the kernel for each address: 110,000 to 205,000 after five seconds, about its own limit
  of 200,000. The flows disappear, but the allocator of the C library keeps the memory of its many pools, and every flood adds
  some. In 15 minutes with 202 attacks it grew from 18 to 2,791 MB in block mode, and with 201 attacks to 1,679 MB in monitor mode. The code before
  stage 3B shows the same, and the telemetry does not change it (902 MB with it, 933 MB without, after 70 seconds). An attacker needs only one host.
  `switch_settings.py` limits it without any change of the defense: Open vSwitch gets one pool of memory (`MALLOC_ARENA_MAX=1`). `start.sh`
  applies it, `switch_settings.py off` undoes it. A lower `flow-limit` was tested as well and is not used: it made honest users wait during
  such a flood. Not solved: the attacker still makes the switch work, and takes answers from honest users in monitor mode. A switch that is not started by
  `start.sh` has the old behaviour until somebody calls the program. Measurements: [06](../research/stage-3b/06_PERFORMANS_KARSILASTIRMASI.md).
- **Recordings are sensitive.** They hold all addresses of the network. They are off by default, readable only for the owner, and not encrypted.
- The telemetry cannot delay a decision: it gets copies, and drops them if it is too slow. A test compares all decisions, rules and arrived
  packets with and without it.
- `datalab/attacks.py` sends floods. It works only in a container without a network that `session.py` has checked, and only to addresses of the lab.
- SG-H1 to SG-N5 and Y-2 to Y-7 are unchanged. **Y-1 remains open** pending the 60-minute run at the end of 3B. The
  [15-minute runs](../research/stage-3b/06_PERFORMANS_KARSILASTIRMASI.md) do not establish endurance. Controller RSS ended at 76 MB
  in block mode and 152 MB in monitor mode. Of 90,000 requests per run, h1 missed 712 replies in block mode and 5,844 in monitor mode.
  All 712 block-mode losses coincided with switch reconnects. In monitor mode, 211 losses fell outside the time windows for reconnects
  and identity copying. All ten seconds in which they happened are 2 to 6 seconds after the start of such a flood of random addresses, and these
  times are only 10 % of the run. Monitor mode forwards floods, so this is the expected cause, but timing alone does not prove it. The logs do not identify the exact build.

## False positives and accepted results

| Tool | Result | Assessment |
| --- | --- | --- |
| Semgrep | Missing CSRF protection | False positive. The token is sent in a header, not in a cookie, so browsers never attach it on their own. |
| Semgrep | Backend image has no `USER` | Accepted. It starts as root to take ownership of the mounted database folder, then drops to `node`. Verified: process user 1000. |
| Semgrep | `http` server without TLS | Accepted for localhost. See remaining risks. |
| Semgrep | Unencrypted request to the backend | Accepted. The request stays inside the Docker network. |
| Semgrep | `pickle` in `api_server_lstm.py` | Accepted. Only the file of this repository is loaded, its SHA-256 is checked, and it is not in the image. |
| ZAP | Private IP disclosure | False positive. These are the Mininet addresses drawn in the topology map. |
| ZAP | Suspicious comments | False positive. The word "query" in minified library code. |
| ZAP | Warnings on the AI service | Accepted. They concern the Swagger page, which has been removed since. |
| ZAP | Remaining header and caching notes | Informational. |

## Remaining risks

1. **Leaked passwords** (finding 4) stay valid wherever they were reused until someone changes them.
2. **The model misses slower floods.** It decides like one rule: packets below 128 bytes on average and more than about
   16,500 per second. Stage 2 added rules for sums, connection attempts and packets that nobody answers, but slower floods
   and requests that a server really answers are still missed. This is the first item of stage 3A (SG-A1). The accuracy in the
   README is valid for its own dataset only.
3. **Only described ports are protected against changed and copied addresses.** At ports without a type in the
   [network policy](../../README.md#network-policy), the controller still guesses. A host port without `macs` belongs to the
   first network card that is seen there.
4. **A flood can hide in a real connection.** Whoever downloads something can send small packets within the same connection,
   up to one for each 1,000 bytes that it gets. The server drops them, but they arrive.
5. **The token is in `localStorage`**, where a cross-site scripting bug could read it. None was found
   and the CSP reduces the risk. An `HttpOnly` cookie would be stronger, but needs CSRF protection.
6. **No TLS.** Before opening the dashboard to a network, put a reverse proxy with HTTPS on the same
   machine, keep the ports on `127.0.0.1`, and set `TRUST_PROXY=1`.
7. **Any program on the host can pretend to be a switch** in the default profile, because the local OpenFlow
   port has no login. Use the profile on a trusted, single-user host only.
8. **Login limits can still be used against others.** Ten wrong passwords block one account and fifty
   block every login from that address for 15 minutes. Behind Docker, clients can share one address. Open
   sessions keep working, and a restart clears the limits.

## What was not tested

- **The corrections after the third review** (631891b, 7352e6f) were tested, but not reviewed by anyone else. The same is true for
  the last corrections of stage 2 (9786d9e, 11ac6d5, f4d28ad) and for all of stage 2.5.
- **Other switches.** Everything ran on Open vSwitch 3.5 on one computer. Switches without meters, TCP flags or the action
  NORMAL exist only in the emulator of the tests.
- **More than 60 minutes** without a break. The last correction of stage 2.5 (9b6209f) came after the 60 minutes and was tested only for some minutes. Also not tested: more than eight hosts with real traffic, and links with losses or delays.
- **The GitHub Actions run.** The branch was not pushed. Its test jobs were reproduced in Linux containers.
- **`start.sh` on a Linux desktop.** It opens terminal windows. The controller command and the topology it
  uses were tested in the Mininet container instead.
- **A real TLS proxy and remote clients.** `TRUST_PROXY` is covered by automated tests only.
- **Attacks by a logged-in user with a scanner.** The ZAP baseline is passive and does not log in. Access
  rules for logged-in users are covered by the automated tests and the attempts of both reviews.

## Upgrading an existing installation

1. Stop the old services and take a protected backup of the SQLite directory. Keep the panel on
   localhost while checking the accounts. Do not run an older server against the upgraded database.
2. Follow the [configuration guide](../../README.md#installation). Generate three independent keys.
   Rotate any previously exposed JWT and service keys. Changing `JWT_SECRET` invalidates old tokens.
   Add the unquoted `CONTROLLER_API_KEY` to the project `.env`. Restart the host controller after changing it.
3. Start the new services with `docker compose up -d --build` and check `docker compose logs node-backend`.
   The first migration locks **all existing accounts on databases without token_version** because
   those installations allowed unauthenticated account creation. On previously upgraded databases,
   admins still using the known default password are locked. Other users on those databases keep
   their passwords. Review them separately, including any credentials exposed in Git history.
4. Match the numeric ID, name and role in each `[SECURITY]` line to a verified account owner.
   Recover a trusted administrator first. Replace `1` below with that account's **verified ID**.

   ```bash
   docker compose exec --user node node-backend node server.js recover-account 1
   ```

   On a native installation run `node server.js recover-account 1` from the backend directory
   with the same configuration and database path as the server. Use an interactive terminal.
   Enter a new password twice at the hidden prompts. Never put a password in a command argument.
   The local command accepts locked accounts only. It updates the password, invalidates old
   sessions and records the recovery in the audit log in one transaction. No restart is required.
   `ADMIN_PASSWORD` applies to an empty database only.
5. Review the account list, remove unrecognized entries and recover only known users.
   Change any exposed password everywhere it was reused. Account recovery does not remove
   historical copies of the database or change credentials outside SynGuard.
6. Update the Mininet host with `pip install -r requirements.txt -c constraints.txt`.
   See [OpenFlow configuration](../../README.md#remote-openflow-switches) for remote switches.
   Keep pre-upgrade incident data separate from trusted evidence.

## Repeating the checks

```bash
cd synguard-dashboard/backend && npm ci && npm test   # backend tests
python -m unittest discover -s tests                  # controller and AI tests
docs/security/scan.sh after HEAD all                  # scans, stack must be running
node docs/security/exploit-check.mjs                  # attacks, writes test data
docs/security/mininet/run.sh HEAD basic               # real traffic, about 4 minutes, also: forged, misuse, hide, control, recover
docs/security/performance/run.sh HEAD 15 0            # speed of the controller
```

Screenshots from the running system: [live alert](after/ui-live-alert.jpg),
[user management](after/ui-user-management.jpg).
