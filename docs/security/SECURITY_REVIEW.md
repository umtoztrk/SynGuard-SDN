# Security review of the SynGuard dashboard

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
| 1 | Critical | User management works without logging in | Manual | 8798ac5 |
| 2 | High | JWT signing key published in the source | Manual, SAST | f045656 |
| 3 | High | Default account `admin` / `admin123` | Manual | a8eb538 |
| 4 | High | User database with password hashes in public git history | Manual | Action needed |
| 5 | High | Anyone can post fake detections | Manual | 84d9e6c |
| 6 | High | Open inference API makes the service key useless | Manual | c46c615 |
| 7 | High | Socket.IO trusts a user ID from the client | Manual | 6fb6744 |
| 8 | High | One anonymous login request stops the server | Manual | 5a43e4a |
| 9 | High | Vite development server exposed to the network | Manual, dependency scan | 9928b64 |
| 10 | High | Git history and secrets copied into the AI image | Manual | 510c275, 9590f39 |
| 11 | Medium | Incidents readable without logging in | Manual | 5daa9aa |
| 12 | Medium | Password change is open and trusts a username | Manual | dba026d |
| 13 | Medium | Unlimited password guessing | Manual | b401ae0 |
| 14 | Medium | Every website may read responses (CORS) | Manual, DAST | dfc72ed |
| 15 | Medium | Dependencies with known vulnerabilities | Dependency scan | f2a7852 |
| 16 | Medium | Unsupported base images, builds ignore the lockfile | Manual | d0966b5, 9590f39 |
| 17 | Medium | No input validation | Manual | 5a43e4a, 7acf941 |
| 18 | Low | Login reveals which usernames exist | Manual | ead0fbe |
| 19 | Low | Misspelled package `brcypt` | Manual | 63d810f |
| 20 | Low | Stack traces, SQL errors and missing security headers | Manual, DAST | 394b4fc, 9928b64, 1633d91 |
| 21 | Low | Containers run as root | SAST | d0966b5, 9590f39, 9928b64 |
| 22 | Low | Two simultaneous requests can delete the last admins | Manual | 566fa3c |
| 23 | Low | CI actions can be changed by others, token not restricted | SAST | 1e2c7d6 |
| 24 | Low | Dead code that would add `admin` / `admin` | Manual | c4fc381 |
| 25 | High | The defence cuts off the attacked server and innocent hosts for good | Mininet | 419b171, 8b83b0d, e26edbc, 292937b, ff7cb2b, 27a510c, 3c32c5c |
| 26 | High | One flood from forged addresses ends the detection on a switch | Mininet, review | a59c21d, 862abcb, b92584d, b06a316, 24d070b, 63843f4 |
| 27 | High | The controller does not start with current os-ken versions | Mininet | b52598f |
| 28 | Medium | Floods with content and UDP floods are never detected | Review | ec1e1c4 |
| 29 | Medium | A stolen session survives a password change | Manual | 14f1c31, 619fede |
| 30 | Low | No record of who added or deleted users | Manual | d67ff57, 8e3f6c4 |
| 31 | Low | The dashboard shows invented numbers and hides its alerts | Manual, Mininet | b8926de, dbfa01f, de9eac1, 9c7b7c8 |
| 32 | Low | The LSTM service does not start and has no protections | Manual | ff6a954, b40c789 |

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
- **Evidence:** Check 3, startup tests. **Existing databases keep the old account.** The server prints a
  `[SECURITY]` warning at every start until its password is changed, see
  [Upgrading](#upgrading-an-existing-installation).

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
  the real owner send traffic to each other, this echo gets 5 seconds to stop by itself. Counters are kept per switch and use the switch's own clock. Below 10 packets per second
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
| Medium | Malformed requests counted as failed logins. Ten locked one account and fifty locked everyone out for 15 minutes. A website the admin visits could send them. | First round | 536ec15, bcae873 |
| Medium | The server did not mention that an old database still accepts `admin123`. | `main` | 5d28396 |
| Low | An IPv6 address may carry any text after a `%`, which allowed forged log lines. This report had claimed that such text was rejected. | First round | f3ab548 |
| Low | An expired tab logged out a newer session in another tab. | First round | d185e69 |
| Low | `JWT_SECRET` and `SERVICE_API_KEY` could be identical, so the AI service's key could sign admin tokens. | First round | 658bcad |
| Low | After a short database lock the live view never reconnected, and the raw SQLite error was sent to the client. | First round | eab3a2a |
| Low | Startup problems were hidden: exit code 0 without a database, a failed first admin reported as created, invalid `PORT` and `CORS_ORIGIN` accepted. | Both | 9936b13, 8bb38f8 |
| Low | The dashboard no longer worked at `http://127.0.0.1:5173`. | First round | f69aeae |
| Low | The database file was readable by other users of the host. | `main` | 872e7a9 |
| Low | Eight protections had no test, and one broken protection would have made the tests hang. | First round | 2d68a9f, 89e0375 |

### Second review

Another AI agent reviewed everything added since then, again before reading this report. It found no way
past the login, role, session or service key checks. Its findings about the controller, the model and the
sessions are part of findings 25-29 above. These were mistakes in the second round:

| Severity | Problem | Fixed in |
| --- | --- | --- |
| Medium | With many rules, a switch answers in several messages, and the controller asked again after the first one. It worked on counters up to 22 seconds old, although commit 862abcb claims it cannot fall behind. | b92584d, e6a3b65 |
| Low | If the browser left during a password change, other live connections of the account stayed open. | 619fede |
| Medium | A host whose address was forged was cut off for a minute, although commit 8b83b0d claims everyone else keeps their connection. The same wrong claim in b06a316 was found later, when the scenario was run again. | b06a316, ff7cb2b, 27a510c |
| Low | After a block expired, the first measurement was averaged over the whole pause, so the attack ran longer each time. | c83f87d |

### Third review

Another AI agent reviewed the last changes to the controller, again before reading this report, and advised
against pushing them as they were.

| Severity | Problem | Fixed in |
| --- | --- | --- |
| High | The echo logic of ff7cb2b could take the real attack for an echo of the server's answers and ignore it, even in an ordinary flood. In one of ten test floods this took 12.9 seconds. | 3c32c5c |
| Medium | Every forged MAC address was remembered for ever, and removing old notes made each packet about 20 times slower to handle. | 63843f4 |
| Low | Notes about installed rules were kept when a switch reconnected, although it may have lost the rules. | 63843f4 |

The reviewer tried to fix the first problem by comparing packet rates and found that rates cannot tell an
attack from an innocent host's reaction. The fix compares the MAC addresses of both sides instead.

### Do the tests notice a broken protection?

In a temporary copy, 103 protections were removed one at a time: 64 in the backend, 39 in the controller and
the XGBoost service. The tests failed for all 103. The reviews had found gaps with the same method, so
this list may still be incomplete.

## False positives and accepted results

| Tool | Result | Assessment |
| --- | --- | --- |
| Semgrep | Missing CSRF protection | False positive. The token is sent in a header, not in a cookie, so browsers never attach it on their own. |
| Semgrep | Backend image has no `USER` | Accepted. It starts as root to take ownership of the mounted database folder, then drops to `node`. Verified: process user 1000. |
| Semgrep | `http` server without TLS | Accepted for localhost. See remaining risks. |
| Semgrep | Unencrypted request to the backend | Accepted. The request stays inside the Docker network. |
| Semgrep | `pickle` in `api_server_lstm.py` | Accepted. The file is part of this repository and not in the image. Never load one from elsewhere. |
| ZAP | Private IP disclosure | False positive. These are the Mininet addresses drawn in the topology map. |
| ZAP | Suspicious comments | False positive. The word "query" in minified library code. |
| ZAP | Warnings on the AI service | Accepted. They concern the Swagger page, reachable only from this computer. |
| ZAP | Remaining header and caching notes | Informational. |

## Remaining risks

1. **Leaked passwords** (finding 4) stay valid wherever they were reused until someone changes them.
2. **The model misses slower floods.** SYN floods of empty packets are detected from about 16,750 packets per
   second, floods with content or UDP from 50,000. Below that the model sees normal traffic. This needs a
   model trained on such attacks. The accuracy in the README is valid for its own dataset only.
   The limit works in both directions: the confirmations of a very fast download are empty packets as well. The
   lab reached 12,000 per second; a faster network could reach the limit and have a download blocked.
3. **A copied identity is not recognised.** An attacker who copies both the MAC and the IP address of another
   host cannot be told apart from it. The switches then also send that host's traffic to the attacker. While
   a port is flooded with random MAC addresses, real new hosts behind the same port are ignored too.
4. **The controller expects one address per host.** A router behind a switch port would be blocked as a
   forger. Raise `MAX_SOURCES_PER_HOST` if you add one. Such blocks appear only in the controller's terminal,
   not in the dashboard.
5. **The token is in `localStorage`**, where a cross-site scripting bug could read it. None was found
   and the CSP reduces the risk. An `HttpOnly` cookie would be stronger, but needs CSRF protection.
6. **No TLS.** Before opening the dashboard to a network, put a reverse proxy with HTTPS on the same
   machine, keep the ports on `127.0.0.1`, and set `TRUST_PROXY=1`.
7. **Any program on the host can call port 8000** and create incidents.
8. **Login limits can still be used against others.** Ten wrong passwords block one account and fifty
   block every login from that address for 15 minutes. Behind Docker, clients can share one address. Open
   sessions keep working, and a restart clears the limits.

## What was not tested

- **The corrections after the third review** (3c32c5c, 63843f4) were tested, but not reviewed by anyone else.
- **The GitHub Actions run.** The branch was not pushed. Its test jobs were reproduced in Linux containers.
- **`start.sh` on a Linux desktop.** It opens terminal windows. The controller command and the topology it
  uses were tested in the Mininet container instead.
- **A real TLS proxy and remote clients.** `TRUST_PROXY` is covered by automated tests only.
- **Attacks by a logged-in user with a scanner.** The ZAP baseline is passive and does not log in. Access
  rules for logged-in users are covered by the automated tests and the attempts of both reviews.

## Upgrading an existing installation

The old secret and password are public, so both must be replaced.

1. Create `.env` (see the README) with **new** values. The new `JWT_SECRET` ends all old sessions.
2. Keep the dashboard on localhost and start it: `docker compose up -d --build`.
3. Look for `[SECURITY]` in `docker compose logs node-backend`. If it appears, log in as `admin`, open
   **User Management**, and change the password with the key icon on your own row. This also ends every
   session that someone else opened with `admin123`. A database that already has users ignores `ADMIN_PASSWORD`.
4. Delete every account you do not recognise. Anyone could have added one.
5. Update the packages on the Mininet machine: `pip install -r requirements.txt`.
6. Do not rely on old incidents as evidence. Anyone could have written them.

If the old data is not needed, stop the stack and delete `db_data/` instead. The next start creates a
new database with the admin from `.env`. Steps 1-3 were tested with a database made by the old version.

## Repeating the checks

```bash
cd synguard-dashboard/backend && npm ci && npm test   # backend tests
python -m unittest discover -s tests                  # controller and AI tests
docs/security/scan.sh after HEAD all                  # scans, stack must be running
node docs/security/exploit-check.mjs                  # attacks, writes test data
docs/security/mininet/run.sh HEAD basic               # real traffic, about 4 minutes
```

Screenshots from the running system: [live alert](after/ui-live-alert.jpg),
[user management](after/ui-user-management.jpg).
