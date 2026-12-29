const crypto = require('crypto');
const { finished } = require('stream');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const http = require('http');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3').verbose();
const { loadConfig, initialAdmin, ConfigError } = require('./config');
const { createAuth, requireServiceKey, fail } = require('./auth');
const { checkCredentials, checkNewPassword, checkNewUser, checkReport, cleanController, isText } = require('./validation');
const { prepareIncidents, storeIncidents, readIncidents, limitIncidents, isCardPolicy } = require('./incidents');
const { createAudit } = require('./audit');
const { createRetention } = require('./retention');
const passwords = require('./passwords');
const { createLiveState } = require('./liveState');
const { loginLimits, passwordChangeLimit } = require('./rateLimits');

// Configuration errors explain themselves; anything else is printed in full.
function stopStartup(err) {
    console.error('[FATAL]', err instanceof ConfigError ? err.message : err);
    process.exit(1);
}

let config;
try {
    config = loadConfig();
} catch (err) {
    stopStartup(err);
}

const app = express();
app.set('trust proxy', config.trustProxy);

app.use(helmet());
app.use(cors({ origin: config.corsOrigins }));
// Reports of the controller are larger than what a browser may send. The key is checked first.
app.use('/api/traffic-log', requireServiceKey(config.serviceApiKey), express.json({ limit: '1mb' }));
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, {
    // A page whose connection broke silently shows old data. Notice it within 10 seconds, not 45.
    pingInterval: 5000,
    pingTimeout: 5000,
    cors: { origin: config.corsOrigins, methods: ["GET", "POST"] },
    // Browsers do not apply CORS to WebSocket, so check the Origin header here as well.
    // Clients outside a browser send no Origin and still need a valid token.
    allowRequest: (req, callback) => {
        const { origin } = req.headers;
        callback(null, !origin || config.corsOrigins.includes(origin));
    }
});

// ==========================================
// 1. DATABASE (SQLite) SETUP AND TABLES
// ==========================================
const recovering = process.argv[2] === 'recover-account';
const dbMode = sqlite3.OPEN_READWRITE | sqlite3.OPEN_FULLMUTEX | (recovering ? 0 : sqlite3.OPEN_CREATE);
const db = new sqlite3.Database(config.dbPath, dbMode, (err) => {
    if (err) stopStartup(new ConfigError(`Cannot open the database ${config.dbPath}: ${err.message}`));
    console.log("[+] SQLite Database Connection Successful (synguard.db)");
});
// One statement after the other. If several run at once and the first finds the database locked, SQLite
// keeps it open and rolls the others back with it, although they have been reported as successful.
db.serialize();

// Promise versions of the sqlite3 calls. A failed query rejects, and Express 5 turns
// that into an error response instead of crashing the process.
const dbGet = (sql, params = []) => new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
});

const dbAll = (sql, params = []) => new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows)));
});
const dbRun = (sql, params = []) => new Promise((resolve, reject) => {
    db.run(sql, params, function (err) { return err ? reject(err) : resolve(this); });
});

const { signToken, userFromToken, requireAuth, requireAdmin } = createAuth({
    jwtSecret: config.jwtSecret,
    findUser: (id, sessionId) => dbGet(`SELECT id, username, role, created_at, token_version FROM users
        WHERE id = ? AND reset_required = 0 AND NOT EXISTS (SELECT 1 FROM ended_sessions WHERE id = ?)`, [id, sessionId]),
});

const PUBLISHED_ADMIN_PASSWORD = 'admin123';

async function prepareDatabase() {
    // VERY CRITICAL: Forcefully enabling Relational Database (Foreign Key) feature!
    await dbRun("PRAGMA foreign_keys = ON;");
    // Another program, for example a backup, can hold the database for a moment. The controller waits 3 seconds
    // for an answer, so do not try for longer than one.
    await dbGet('PRAGMA busy_timeout = 1000');

    // Users (Admins) Table
    await dbRun(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        token_version INTEGER NOT NULL DEFAULT 0,
        reset_required INTEGER NOT NULL DEFAULT 0
    )`);
    // Before token_version, accounts could be created without authentication.
    // Require local verification of each legacy account. Migrate atomically so
    // an interrupted upgrade cannot skip the reset on the next start.
    await dbRun('BEGIN IMMEDIATE');
    try {
        const columns = new Set((await dbAll('PRAGMA table_info(users)')).map(c => c.name));
        if (!columns.has('reset_required')) {
            await dbRun('ALTER TABLE users ADD COLUMN reset_required INTEGER NOT NULL DEFAULT 0');
        }
        if (!columns.has('token_version')) {
            await dbRun('ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0');
            await dbRun('UPDATE users SET reset_required = 1, token_version = token_version + 1');
        }
        // Already upgraded databases can still have the published default.
        const admins = await dbAll("SELECT id, password FROM users WHERE role = 'admin' AND reset_required = 0");
        for (const admin of admins) {
            if (await passwords.compare(PUBLISHED_ADMIN_PASSWORD, admin.password)) {
                await dbRun('UPDATE users SET reset_required = 1, token_version = token_version + 1 WHERE id = ?', [admin.id]);
            }
        }
        await prepareIncidents({ dbAll, dbRun });
        await dbRun('COMMIT');
    } catch (err) {
        await dbRun('ROLLBACK');
        throw err;
    }

    // Logins that ended before their token expires
    await dbRun(`CREATE TABLE IF NOT EXISTS ended_sessions (
        id TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
    )`);

    // Who did what, for later investigation. Names are stored as text on purpose, so that an
    // entry stays readable after the account is deleted.
    await dbRun(`CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        action TEXT NOT NULL,
        actor TEXT,
        target TEXT,
        address TEXT
    )`);
    await retention.start();

    // Create the first admin from the environment (only if no users exist)
    const { count } = await dbGet(`SELECT count(*) as count FROM users`);
    if (count === 0) {
        const admin = initialAdmin(process.env);
        await dbRun(`INSERT INTO users (username, password, role) VALUES (?, ?, ?)`,
            [admin.username, await passwords.hash(admin.password), "admin"]);
        console.log(`[+] First admin account created: ${admin.username}`);
    }

    for (const user of await dbAll('SELECT id, username, role FROM users WHERE reset_required = 1')) {
        console.warn('[SECURITY] Locked legacy account. Verify ownership before local recovery:', JSON.stringify(user));
    }
}

const live = createLiveState((event, data) => io.emit(event, data));
setInterval(live.tick, 1000).unref();

// The admin who opened the dashboard last and is still connected. New incidents are assigned to them.
function onDutyAdminId() {
    const admins = [...io.sockets.sockets.values()].filter((socket) => socket.data.user?.role === 'admin');
    return admins.at(-1)?.data.user.id ?? null;
}

// Reject the connection before any event is exchanged if the token is not valid.
io.use(async (socket, next) => {
    try {
        socket.data.user = await userFromToken(socket.handshake.auth?.token);
        next(socket.data.user ? undefined : new Error('unauthorized'));
    } catch (err) {
        // For example a locked database. The message is sent to the client, so keep it general.
        console.error("[-] Socket login failed:", err);
        next(new Error('unavailable'));
    }
});

io.on('connection', (socket) => {
    const { user } = socket.data;
    console.log(`🟢 Frontend Connected! Socket ID: ${socket.id}`);

    // The current state, so that a page opened during an attack does not look normal
    socket.emit('system-status', live.status());
    socket.emit('attacks', live.attacks());

    // A socket outlives the request that opened it, so end it when the token expires
    // or the account is deleted (see DELETE /api/users/:id). After a logout this also closes the
    // other tabs of the same browser.
    socket.join([`user:${user.id}`, `session:${user.sessionId}`]);
    const expiry = setTimeout(() => socket.disconnect(true), user.tokenExpiresAt - Date.now());

    socket.on('disconnect', () => {
        clearTimeout(expiry);
        console.log(`🔴 A user disconnected from the UI.`);
    });
});

// The action has already happened, so a problem here is not shown to the user. The entry waits until it can be stored.
const auditLog = createAudit(dbRun);
function audit(req, action, { actor = req.user?.username, target } = {}) {
    auditLog.add(action, actor, target, req.ip);
}

const retention = createRetention({
    dbGet, dbRun, limitIncidents,
    limits: { incidents: config.incidentLimit, audit_log: config.auditLimit },
    onDeleted: (table, count) => auditLog.add('old_entries_deleted', 'system', `${count} from ${table}`, null),
});

// ==========================================
// 2. SECURE LOGIN API
// ==========================================
// Compared when the username does not exist, so both cases take the same time.
const UNKNOWN_USER_HASH = passwords.hashSync(crypto.randomBytes(32).toString('hex'));

// Runs before the rate limit, so that only real login attempts reach the counter.
const requireCredentials = (req, res, next) => {
    const problem = checkCredentials(req.body ?? {});
    if (problem) return fail(res, 400, problem);
    next();
};

const loginHandler = async (req, res) => {
    const { username, password } = req.body;
    const user = await dbGet(`SELECT * FROM users WHERE username = ?`, [username]);

    // Cryptographically Compare Password
    const match = await passwords.compare(password, user ? user.password : UNKNOWN_USER_HASH);
    // One message for both cases, so the answer does not reveal which usernames exist
    if (!user || user.reset_required || !match) {
        // People sometimes type their password into the username field, so unknown names are not stored.
        audit(req, 'login_failed', { target: user ? user.username : '(unknown user)' });
        return fail(res, 401, "Invalid username or password.");
    }
    audit(req, 'login', { actor: user.username });

    // Login Successful -> Generate JWT Token
    res.status(200).json({
        success: true,
        message: "Login Successful",
        token: signToken(user),
        role: user.role,
        username: user.username,
        user_id: user.id
    });
};

// CONNECTING ALL UI LOGIN TABS (User/Admin) TO THE SAME DATABASE!
app.post('/api/login', requireCredentials, loginLimits, loginHandler);
app.post('/api/admin/login', requireCredentials, loginLimits, loginHandler);
app.post('/api/auth/login', requireCredentials, loginLimits, loginHandler);

// Ends this login on the server. Forgetting the token in the browser is not enough: whoever has a
// copy of it could go on for up to 8 hours.
app.post('/api/logout', requireAuth, async (req, res) => {
    await dbRun('DELETE FROM ended_sessions WHERE expires_at < ?', [Date.now()]);
    await dbRun('INSERT OR IGNORE INTO ended_sessions (id, expires_at) VALUES (?, ?)', [req.user.sessionId, req.user.tokenExpiresAt]);
    audit(req, 'logout');
    io.in(`session:${req.user.sessionId}`).disconnectSockets(true);
    res.json({ success: true });
});

// ==========================================
// 3. PERSISTENT INCIDENT LOGS API
// ==========================================
app.get('/api/incidents', requireAuth, async (req, res) => {
    // For older ones add ?before=<id of the last entry>
    const before = req.query.before === undefined ? null : Number(req.query.before);
    if (before !== null && !Number.isInteger(before)) return fail(res, 400, "Invalid incident id.");
    res.json(await readIncidents(dbAll, before));
});

// For Docker and monitoring tools. Without a login, so it tells nothing about the network.
app.get('/api/health', async (req, res) => {
    const works = await dbGet('SELECT 1 AS works FROM users LIMIT 1').then(() => true, () => false);
    res.status(works ? 200 : 503).json({ status: works ? 'ok' : 'database not available' });
});

// How the parts of the system are doing, for people who are logged in
app.get('/api/system', requireAuth, async (req, res) => {
    res.json({
        detection: live.status(),
        backend: { uptime: Math.round(process.uptime()), memory_mb: Math.round(process.memoryUsage.rss() / 2 ** 20) },
        archive: { ...await retention.state(), waiting_audit_entries: auditLog.waiting(), lost_audit_entries: auditLog.lost() },
    });
});

// ==========================================
// 4. DATA INCOMING FROM PYTHON AI ENGINE
// ==========================================
// The controller sends what it has measured, decided and done. Nothing is judged again here: an
// exception for single addresses would hide every attack that uses such an address as its source.
app.post('/api/traffic-log', async (req, res) => {
    const report = { ...req.body, controller: cleanController(req.body?.controller) };
    const problem = checkReport(report);
    if (problem) return fail(res, 400, problem);

    const time = new Date().toLocaleTimeString('en-US', { hour12: false });
    // A. GRAPHS AND TOPOLOGY
    if (report.measurements.length) io.emit('traffic-updates', report.measurements);
    // A stale retry is acknowledged but must not reach the terminal or live alerts.
    // On a storage error keep showing fresh alerts with the "not stored" warning.
    let failure = null;
    let events = report.events;
    if (events.length) {
        try {
            const rows = await storeIncidents(dbAll, events, onDutyAdminId());
            const written = new Set(rows.map((row) => row.event_id));
            events = events.filter((event) => written.has(event.event_id));
        } catch (err) { failure = err; }
    }
    const current = live.update(report.controller, events, !failure);
    // B. ON-SCREEN TERMINAL
    const lines = report.measurements.map((m) => ({ text: `[${time}] switch ${m.switch} | ${m.src_ip} -> ${m.dst_ip} | `
        + `${m.packets_per_second} packets/s | ${m.result}${typeof m.probability === 'number' ? ` | model ${(m.probability * 100).toFixed(1)}%` : ''}` }));
    for (const e of current) {
        if (e.kind === 'burst_candidate') {
            lines.push({ important: false, text: `[${time}] INFO | ${e.reason}` });
            continue;
        }
        if (e.kind === 'slow_flood') {
            lines.push({ important: true, text: `[${time}] WARNING | ${e.src_ip ?? e.src_mac ?? 'unknown sender'} -> ${e.dst_ip ?? 'unknown target'} | not blocked | ${e.reason}` });
            continue;
        }
        const type = isCardPolicy(e) ? 'CARD POLICY' : e.kind.toUpperCase();
        const target = e.dst_ip ?? e.dst_mac ?? (e.target_scope === 'switch_capacity' ? 'switch capacity'
            : e.target_scope === 'ingress_port' ? 'ingress port ' + e.ingress_port : 'any');
        lines.push({ important: true, text: `[${time}] ${type} | ${e.src_ip ?? e.src_mac ?? 'unknown sender'} -> `
            + `${target} | block: ${e.block} | ${e.reason}` });
    }
    if (lines.length) io.emit('terminal-events', lines);

    if (failure) {
        console.error("[-] Incident could not be stored:", failure.message);
        return fail(res, 503, "Incidents could not be stored.");
    }
    if (events.length) {
        io.emit('incidents-changed');
        retention.added(events.length);
    }
    res.json({ stored: report.events.length });
});

// ==========================================
// 5. USER MANAGEMENT (Admins Only)
// ==========================================
// The logged-in user's own record (My Profile page)
app.get('/api/users/me', requireAuth, (req, res) => {
    const { id, username, role, created_at } = req.user;
    res.json({ id, username, role, created_at });
});

app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
    res.json(await dbAll(`SELECT id, username, role, created_at, reset_required FROM users`));
});

app.post('/api/users', requireAuth, requireAdmin, async (req, res) => {
    const { username, password, role } = req.body ?? {};
    const problem = checkNewUser({ username, password, role });
    if (problem) return fail(res, 400, problem);

    try {
        const hashedPw = await passwords.hash(password);
        const { lastID } = await dbRun(`INSERT INTO users (username, password, role) VALUES (?, ?, ?)`, [username, hashedPw, role]);
        audit(req, 'user_created', { target: `${username} (${role})` });
        res.json({ id: lastID, username, role });
    } catch (err) {
        if (err.code !== 'SQLITE_CONSTRAINT') throw err;
        fail(res, 400, "Username already exists.");
    }
});

// 🛡️ SECURE DELETE: The last admin in the system cannot be deleted!
app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
    const userId = Number(req.params.id);
    if (!Number.isInteger(userId)) return fail(res, 400, "Invalid user id.");

    const user = await dbGet(`SELECT username, role FROM users WHERE id = ?`, [userId]);
    if (!user) return fail(res, 404, "User not found!");

    // Counting and deleting in one statement: two simultaneous requests cannot both pass the check.
    const { changes } = await dbRun(
        `DELETE FROM users WHERE id = ? AND (role <> 'admin' OR reset_required = 1 OR
         (SELECT count(*) FROM users WHERE role = 'admin' AND reset_required = 0) > 1)`,
        [userId]
    );
    if (changes === 0) {
        return fail(res, 400, "You cannot delete the LAST admin in the system! You cannot lock out the system.");
    }

    audit(req, 'user_deleted', { target: `${user.username} (${user.role})` });

    io.in(`user:${userId}`).disconnectSockets(true);
    res.json({ deleted: changes, message: "User successfully deleted." });
});

// 🔐 PASSWORD CHANGE: always for the logged-in user, never for a name sent by the client
app.post('/api/users/change-password', requireAuth, passwordChangeLimit, async (req, res) => {
    const { oldPassword, newPassword } = req.body ?? {};
    if (!isText(oldPassword, 1024)) return fail(res, 400, "Please enter your current password.");
    const problem = checkNewPassword(newPassword);
    if (problem) return fail(res, 400, problem);

    const { password: currentHash } = await dbGet(`SELECT password FROM users WHERE id = ?`, [req.user.id]);
    if (!(await passwords.compare(oldPassword, currentHash))) {
        audit(req, 'password_change_failed');
        return fail(res, 400, "You entered your current password incorrectly!");
    }

    // Also ends every session of this account, in case someone else knew the old password.
    const { changes } = await dbRun(
        `UPDATE users SET password = ?, token_version = token_version + 1 WHERE id = ? AND token_version = ?`,
        [await passwords.hash(newPassword), req.user.id, req.user.token_version]
    );
    if (changes === 0) return fail(res, 409, "Your password was changed at the same moment somewhere else. Please log in again.");
    audit(req, 'password_changed');
    const token = signToken({ ...req.user, token_version: req.user.token_version + 1 });

    // Sockets have to log in again. Wait until the answer is sent, because this browser needs
    // the new token from it to reconnect, or until the browser has left without reading it.
    finished(res, () => io.in(`user:${req.user.id}`).disconnectSockets(true));
    res.status(200).json({ success: true, message: "Your password has been successfully changed!", token });
});

// Newest entries first, 200 at a time. For older ones add ?before=<id of the last entry>.
// Only admins may see who did what.
app.get('/api/audit-log', requireAuth, requireAdmin, async (req, res) => {
    const before = Number(req.query.before ?? Number.MAX_SAFE_INTEGER);
    if (!Number.isInteger(before)) return fail(res, 400, "Invalid entry id.");
    res.json(await dbAll(`SELECT * FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT 200`, [before]));
});

// Last middleware: details go to the server log, the client gets only a short text.
app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    const status = err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) console.error("[-] Unexpected error:", err);
    fail(res, status, status === 500 ? "Internal server error." : "Invalid request.");
});

async function start() {
    if (recovering) {
        const { recoverAccount } = require('./recovery');
        await recoverAccount(process.argv.slice(3), { dbGet, dbRun });
        db.close();
        return;
    }
    await prepareDatabase();
    server.listen(config.port, config.host, () => {
        console.log(`=========================================`);
        console.log(`🚀 SYNGUARD Backend Started on Port ${config.port}`);
        console.log(`🔐 SQL Database and Encryption Active!`);
        console.log(`=========================================`);
    });
}

start().catch(stopStartup);
