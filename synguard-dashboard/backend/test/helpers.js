// Tests run the real server.js in its own process with a temporary database, and talk
// to it over HTTP and Socket.IO exactly like the dashboard and the AI service do.
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const sqlite3 = require('sqlite3');

const SERVER = path.join(__dirname, '..', 'server.js');
const ADMIN = { username: 'root', password: crypto.randomBytes(12).toString('hex') };
const secret = () => crypto.randomBytes(32).toString('hex');

// What the controller reports about an attack, and about a normal flow
const attack = (change = {}) => ({
    event_id: crypto.randomBytes(16).toString('hex'), kind: 'flood', reason: 'Model', age: 0.4, seen_ago: 0.2,
    src_mac: '00:00:00:00:00:04', src_ip: '10.0.0.4', dst_ip: '10.0.0.2', packets_per_second: 45000,
    probability: 0.97, decision_ms: 5.12, block: 'pending', switches: ['1'], ...change,
});
const measurement = (change = {}) => ({
    switch: '1', src_ip: '10.0.0.1', dst_ip: '10.0.0.2', result: 'ALLOW', packets_per_second: 12, probability: 0.01, ...change,
});
const CONTROLLER = { switches: 7, oldest_measurement: 0.8, ai_works: true, mitigation: 'block' };

const freePort = () => new Promise((resolve) => {
    const probe = net.createServer().listen(0, '127.0.0.1', () => {
        const { port } = probe.address();
        probe.close(() => resolve(port));
    });
});

function spawnServer(env) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'synguard-test-'));
    const dbPath = env.DB_PATH || path.join(dir, 'test.db');
    const child = spawn(process.execPath, [SERVER], {
        // Nothing is inherited except PATH and friends, so a developer's own secrets cannot
        // make a "missing variable" test pass or fail by accident.
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env, DB_PATH: dbPath },
    });
    const output = [];
    child.stdout.on('data', (d) => output.push(d));
    child.stderr.on('data', (d) => output.push(d));
    const exited = new Promise((resolve) => child.on('exit', resolve)).then((code) => {
        fs.rmSync(dir, { recursive: true, force: true });
        return code;
    });
    return { child, exited, dbPath, log: () => Buffer.concat(output).toString() };
}

// For startup tests: resolves with the exit code and everything the server printed.
async function runUntilExit(env) {
    const { child, exited, log } = spawnServer({ PORT: String(await freePort()), ...env });
    const timeout = setTimeout(() => child.kill(), 10_000);
    const code = await exited;
    clearTimeout(timeout);
    return { code, log: log() };
}

async function startServer(env = {}) {
    const port = await freePort();
    const settings = {
        PORT: String(port),
        JWT_SECRET: secret(),
        SERVICE_API_KEY: secret(),
        ADMIN_USERNAME: ADMIN.username,
        ADMIN_PASSWORD: ADMIN.password,
        ...env,
    };
    const { child, exited, dbPath, log } = spawnServer(settings);
    const url = `http://${env.LISTEN_ADDRESS || '127.0.0.1'}:${port}`;

    for (let i = 0; ; i += 1) {
        try { await fetch(url); break; } catch {
            if (i > 100 || child.exitCode !== null) throw new Error(`Server did not start:\n${log()}`);
            await new Promise((r) => setTimeout(r, 100));
        }
    }

    async function request(method, route, { token, body, headers } = {}) {
        const res = await fetch(url + route, {
            method,
            headers: {
                ...(body !== undefined && { 'Content-Type': 'application/json' }),
                ...(token && { Authorization: `Bearer ${token}` }),
                ...headers,
            },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        const text = await res.text();
        let json;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        return { status: res.status, headers: res.headers, text, json };
    }

    // Sends a report like the AI service does
    const report = ({ measurements = [], events = [], controller = CONTROLLER } = {}, headers = { 'X-Service-Key': settings.SERVICE_API_KEY }) =>
        request('POST', '/api/traffic-log', { body: { measurements, events, controller }, headers });
    const login = (credentials) => request('POST', '/api/login', { body: credentials });
    return {
        url, log, request, login, report,
        jwtSecret: settings.JWT_SECRET,
        serviceKey: settings.SERVICE_API_KEY,
        // Holds an exclusive lock on the database while fn runs, so every query fails.
        // With 'IMMEDIATE' reading still works and only writing fails.
        withLockedDatabase: async (fn, mode = 'EXCLUSIVE') => {
            const db = new sqlite3.Database(dbPath);
            const run = (sql) => new Promise((resolve, reject) => db.run(sql, (err) => (err ? reject(err) : resolve())));
            await run(`BEGIN ${mode}`);
            try { return await fn(); } finally { await run('COMMIT'); await new Promise((resolve) => db.close(resolve)); }
        },
        // Writes directly to the database file, for data that would take too long to create
        sql: (statements) => new Promise((resolve, reject) => {
            const db = new sqlite3.Database(dbPath);
            db.exec(statements, (err) => db.close(() => (err ? reject(err) : resolve())));
        }),
        isRunning: () => child.exitCode === null,
        tokenFor: async (credentials) => (await login(credentials)).json.token,
        stop: () => { child.kill(); return exited; },
    };
}

module.exports = { ADMIN, CONTROLLER, attack, measurement, secret, runUntilExit, startServer };
