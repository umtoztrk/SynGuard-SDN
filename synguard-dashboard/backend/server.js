const crypto = require('crypto');
const { finished } = require('stream');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const http = require('http');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const { loadConfig, initialAdmin, ConfigError } = require('./config');
const { createAuth, requireServiceKey, fail } = require('./auth');
const { checkCredentials, checkNewPassword, checkNewUser, checkTrafficLog, isText } = require('./validation');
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
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, {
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
    findUserById: (id) => dbGet(`SELECT id, username, role, created_at, token_version
        FROM users WHERE id = ? AND reset_required = 0`, [id]),
});

const PUBLISHED_ADMIN_PASSWORD = 'admin123';

async function prepareDatabase() {
    // VERY CRITICAL: Forcefully enabling Relational Database (Foreign Key) feature!
    await dbRun("PRAGMA foreign_keys = ON;");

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
            if (await bcrypt.compare(PUBLISHED_ADMIN_PASSWORD, admin.password)) {
                await dbRun('UPDATE users SET reset_required = 1, token_version = token_version + 1 WHERE id = ?', [admin.id]);
            }
        }
        await dbRun('COMMIT');
    } catch (err) {
        await dbRun('ROLLBACK');
        throw err;
    }

    // Incidents Table - 🔗 UPDATED WITH FOREIGN KEY
    await dbRun(`CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        source_ip TEXT,
        attack_type TEXT,
        severity TEXT,
        detection_time TEXT,
        probability REAL,
        user_id INTEGER,                  -- New: Which admin handled this?
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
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

    // Create the first admin from the environment (only if no users exist)
    const { count } = await dbGet(`SELECT count(*) as count FROM users`);
    if (count === 0) {
        const admin = initialAdmin(process.env);
        await dbRun(`INSERT INTO users (username, password, role) VALUES (?, ?, ?)`,
            [admin.username, await bcrypt.hash(admin.password, 10), "admin"]);
        console.log(`[+] First admin account created: ${admin.username}`);
    }

    for (const user of await dbAll('SELECT id, username, role FROM users WHERE reset_required = 1')) {
        console.warn('[SECURITY] Locked legacy account. Verify ownership before local recovery:', JSON.stringify(user));
    }
}

// ID of the admin who most recently opened the dashboard. New incidents are assigned to
// them. Set only from a verified token, never from a value sent by the client.
let activeAdminId = null;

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

    if (user.role === 'admin') {
        activeAdminId = user.id;
        console.log(`[+] On-duty Admin is online. Active User ID: ${activeAdminId}`);
    }

    // A socket outlives the request that opened it, so end it when the token expires
    // or the account is deleted (see DELETE /api/users/:id).
    socket.join(`user:${user.id}`);
    const expiry = setTimeout(() => socket.disconnect(true), user.tokenExpiresAt - Date.now());

    socket.on('disconnect', () => {
        clearTimeout(expiry);
        console.log(`🔴 A user disconnected from the UI.`);
        // Note: We don't immediately set activeAdminId to null here to prevent data loss on page refreshes.
    });
});

// The action has already happened, so a problem here is logged but not shown to the user.
function audit(req, action, { actor = req.user?.username, target } = {}) {
    dbRun(`INSERT INTO audit_log (timestamp, action, actor, target, address) VALUES (?, ?, ?, ?, ?)`,
        [new Date().toISOString(), action, actor, target, req.ip])
        .catch((err) => console.error("[-] Audit entry could not be stored:", action, err.message));
}

// ==========================================
// 2. SECURE LOGIN API
// ==========================================
// Compared when the username does not exist, so both cases take the same time.
const UNKNOWN_USER_HASH = bcrypt.hashSync(crypto.randomBytes(32).toString('hex'), 10);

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
    const match = await bcrypt.compare(password, user ? user.password : UNKNOWN_USER_HASH);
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

// ==========================================
// 3. PERSISTENT INCIDENT LOGS API
// ==========================================
app.get('/api/incidents', requireAuth, async (req, res) => {
    // Newest attacks on top (ORDER BY timestamp DESC)
    res.json(await dbAll(`SELECT * FROM incidents ORDER BY timestamp DESC LIMIT 100`));
});

// ==========================================
// 4. DATA INCOMING FROM PYTHON AI ENGINE
// ==========================================
const WHITE_LIST = ["10.0.0.2"]; 

// Normal flows are reported all the time, also during an attack. Without a minimum time
// the next one would remove the alert before anyone can see it.
const ALERT_SECONDS = 10;
let lastAttackAt = 0;

app.post('/api/traffic-log', requireServiceKey(config.serviceApiKey), (req, res) => {
    const { src_ip, status, probability, detection_time, packets_per_second } = req.body ?? {};
    const problem = checkTrafficLog({ src_ip, status, probability, detection_time, packets_per_second });
    if (problem) return fail(res, 400, problem);

    const logTime = new Date().toLocaleTimeString('en-US', { hour12: false });
    
    let dangerLevel = probability * 100;

    if (WHITE_LIST.includes(src_ip)) {
        dangerLevel = 2; 
    }

    // The AI service has already decided and the controller acts on that decision. A second
    // threshold here would show flows as blocked that were allowed.
    // The replies of an attacked server are often rated as an attack as well. They stay visible in
    // the log view, but must not name the server as the attacker.
    const isAttack = status.includes("DROP") && !WHITE_LIST.includes(src_ip);

    // A. GRAPHS AND RIGHT-SIDE PERCENTAGE GAUGE
    io.emit('traffic-update', {
        src_ip: src_ip,
        status: isAttack ? "DROP" : "ALLOW", 
        probability: dangerLevel,  
        confidence: dangerLevel,   
        packetFlow: Math.round(packets_per_second),
        timestamp: Date.now()
    });

    // B. ON-SCREEN TERMINAL
    io.emit('terminal-event', `[${logTime}] AI DETECTION | Target IP: ${src_ip} | Result: ${status} | Probability: ${(probability * 100).toFixed(1)}%`);

    // C. ATTACK STATUS -> PERSISTENT RECORD IN SQL DATABASE
    if (isAttack) {
        lastAttackAt = Date.now();
        io.emit('xai-alert', {
            probability: dangerLevel.toFixed(0),
            reason: `High-frequency Anomaly / DDoS detected. IP: ${src_ip}`,
            alertTime: logTime,
            attacker_ip: src_ip,
            threat_level: "CRITICAL",
            detection_time: detection_time
        });

        // 🚨 Writing directly to the SQL Database instead of RAM!
        const stmt = db.prepare(`INSERT INTO incidents (timestamp, source_ip, attack_type, severity, detection_time, probability, user_id) VALUES (?, ?, ?, ?, ?, ?, ?)`);
        stmt.run([new Date().toISOString(), src_ip, "DDoS L4 Flood", "CRITICAL", detection_time, dangerLevel.toFixed(2), activeAdminId], (err) => {
            if (err) console.error("[-] Incident could not be stored:", err.message);
        });
        stmt.finalize();

    } else if (Date.now() - lastAttackAt > ALERT_SECONDS * 1000) {
        io.emit('xai-alert', null);
    }

    res.status(200).send({ message: "Data processed and saved to database!" });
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
        const hashedPw = await bcrypt.hash(password, 10);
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

    // A deleted id would break the foreign key of every new incident.
    if (activeAdminId === userId) activeAdminId = null;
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
    if (!(await bcrypt.compare(oldPassword, currentHash))) {
        audit(req, 'password_change_failed');
        return fail(res, 400, "You entered your current password incorrectly!");
    }

    // Also ends every session of this account, in case someone else knew the old password.
    const { changes } = await dbRun(
        `UPDATE users SET password = ?, token_version = token_version + 1 WHERE id = ? AND token_version = ?`,
        [await bcrypt.hash(newPassword, 10), req.user.id, req.user.token_version]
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
    server.listen(config.port, () => {
        console.log(`=========================================`);
        console.log(`🚀 SYNGUARD Backend Started on Port ${config.port}`);
        console.log(`🔐 SQL Database and Encryption Active!`);
        console.log(`=========================================`);
    });
}

start().catch(stopStartup);
