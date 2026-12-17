# Security review of the SynGuard dashboard

**Date:** 17 December 2026 · **Compared:** `main` (098e967) and branch `security/hardening`
**Scope:** Node.js backend, React dashboard, FastAPI inference service, Docker files, CI workflow

Every test ran against a local copy on `localhost`. Nothing was run against a third party.

## Summary

The dashboard issued a login token but no endpoint ever checked it. An anonymous visitor
could create an admin account, post fake attacks, stop real incidents from being recorded,
and crash the server with a single request. All of this was demonstrated on the original
version and no longer works.

| Check | Before | After |
| --- | ---: | ---: |
| Anonymous attacks that succeed ([exploit-check.mjs](exploit-check.mjs)) | 16 of 16 | 0 of 16 |
| Automated tests | none | 54 passing |
| npm audit, backend (critical / high / moderate / low) | 2 / 7 / 6 / 0 | 0 / 1 / 3 / 0 |
| npm audit, frontend (critical / high / moderate / low) | 2 / 11 / 5 / 1 | 0 / 0 / 0 / 0 |
| pip-audit, packages installed in the AI image | 0 | 0 |
| Semgrep findings (542 rules) | 12 | 5, all explained below |
| ZAP baseline warning types (dashboard / backend / AI) | 7 / 5 / 9 | 5 / 3 / 9 |
| Ports open to the network | 3 | 0 by default |

**The scanners missed the worst problems.** Neither Semgrep nor the ZAP baseline reported the
missing authentication, the fake incidents, the socket takeover or the crash. These were found
by reading the code and proven with requests. A clean scan would not have meant a safe system.

**A second review found mistakes in the first round of fixes.** They are listed under
[Independent review](#independent-review) and are corrected.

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

## Independent review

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

Afterwards 45 protections were removed one at a time in a temporary copy. The tests failed for all 45.

## False positives and accepted results

| Tool | Result | Assessment |
| --- | --- | --- |
| Semgrep | Missing CSRF protection | False positive. The token is sent in a header, not in a cookie, so browsers never attach it on their own. |
| Semgrep | Backend image has no `USER` | Accepted. It starts as root to take ownership of the mounted database folder, then drops to `node`. Verified: process user 1000. |
| Semgrep | `http` server without TLS | Accepted for localhost. See remaining risks. |
| Semgrep | Unencrypted request to the backend | Accepted. The request stays inside the Docker network. |
| Semgrep | `pickle` in `api_server_lstm.py` | Accepted. The file is part of this repository and not in the image. Never load one from elsewhere. |
| npm audit | `tar`, `glob`, `minimatch`, `nodemon` | Accepted for now. Used only to install packages or during development. Verified: the running server does not load them. |
| ZAP | Private IP disclosure | False positive. These are the Mininet addresses drawn in the topology map. |
| ZAP | Suspicious comments | False positive. The word "query" in minified library code. |
| ZAP | Warnings on the AI service | Accepted. They concern the Swagger page, reachable only from this computer. |
| ZAP | Remaining header and caching notes | Informational. |

## Remaining risks

1. **Leaked passwords** (finding 4) stay valid wherever they were reused until someone changes them.
2. **Changing a password does not end other sessions.** A stolen token works for up to 8 hours.
   Changing `JWT_SECRET` and restarting logs everyone out.
3. **The token is in `localStorage`**, where a cross-site scripting bug could read it. None was found
   and the CSP reduces the risk. An `HttpOnly` cookie would be stronger, but needs CSRF protection.
4. **No TLS.** Before opening the dashboard to a network, put a reverse proxy with HTTPS on the same
   machine and keep the ports on `127.0.0.1`.
5. **Any program on the host can call port 8000** and create incidents.
6. **Blocking by source IP can be abused.** An attacker who forges another host's address can make the
   controller block that host, and the rule has no expiry. This is a design limit of the controller.
7. **Login limits can still be used against others.** Ten wrong passwords block one account and fifty
   block every login from that address for 15 minutes. Behind Docker or a reverse proxy all clients can
   share one address (Express `trust proxy` is not configured). Open sessions keep working. The limits
   are in memory, so a restart clears them.
8. **No audit log** of who added or deleted users.

Not a security issue, but relevant to trust in the data: the dashboard's packet flow value and the
gauge's "Detection Speed" are random numbers (`server.js`, `AttackGaugeWidget.jsx`). The speed in the
incident table is measured by the XGBoost service, but shows a fixed `11.4 ms` when none was sent.

## What was not tested

- **Mininet and the OS-Ken controller.** They need Linux. Detections were sent to `/predict` in the
  controller's format instead. `sdn_controller.py` was not changed.
- **`api_server_lstm.py`.** It sends the service key now, but the model it loads
  (`gercek_model.keras`) is not in the repository. Only its syntax was checked.
- **The GitHub Actions run.** The branch was not pushed. The test job was reproduced in a Linux container.
- **Attacks by a logged-in user with a scanner.** The ZAP baseline is passive and does not log in. Access
  rules for logged-in users are covered by the automated tests and the manual attempts of the
  independent review.
- **Remote clients and a Linux host.** The stack ran on Docker Desktop for Windows. The file ownership of
  `db_data` was tested with a Linux volume.

## Upgrading an existing installation

The old secret and password are public, so both must be replaced.

1. Create `.env` (see the README) with **new** values. The new `JWT_SECRET` ends all old sessions.
2. Keep the dashboard on localhost and start it: `docker compose up -d --build`.
3. Look for `[SECURITY]` in `docker compose logs node-backend`. If it appears, log in as `admin`, open **User Management**, and change the password
   with the key icon on your own row. A database that already has users ignores `ADMIN_PASSWORD`.
4. Delete every account you do not recognise. Anyone could have added one.
5. Generate a new `JWT_SECRET` once more and run `docker compose up -d`. This ends sessions that
   someone may have opened with `admin123` in the meantime.
6. Do not rely on old incidents as evidence. Anyone could have written them.

If the old data is not needed, stop the stack and delete `db_data/` instead. The next start creates a
new database with the admin from `.env`. Steps 1-3 were tested with a database made by the old version.

## Repeating the checks

```bash
cd synguard-dashboard/backend && npm ci && npm test   # automated tests
docs/security/scan.sh after HEAD all                  # scans, stack must be running
node docs/security/exploit-check.mjs                  # attacks, writes test data
```

Screenshots from the running system: [live alert](after/ui-live-alert.jpg),
[user management](after/ui-user-management.jpg).
