const test = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcrypt');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const sqlite3 = require('sqlite3');
const { spawnSync } = require('node:child_process');
const jwt = require('jsonwebtoken');
const { ADMIN, attack, secret, runUntilExit, startServer } = require('./helpers');

const valid = () => ({
    JWT_SECRET: secret(), SERVICE_API_KEY: secret(), ADMIN_USERNAME: ADMIN.username, ADMIN_PASSWORD: ADMIN.password,
});

async function refusesToStart(env, expected) {
    const { code, log } = await runUntilExit(env);
    assert.equal(code, 1, log);
    assert.match(log, expected);
    assert.doesNotMatch(log, /Backend Started/);
}

test('refuses to start without JWT_SECRET', () =>
    refusesToStart({ ...valid(), JWT_SECRET: undefined }, /JWT_SECRET is not set/));

test('refuses the JWT secret that is public in git history', () =>
    refusesToStart({ ...valid(), JWT_SECRET: 'synguard-super-secret-key-123' }, /JWT_SECRET uses a value that is public/));

test('refuses a short JWT secret', () =>
    refusesToStart({ ...valid(), JWT_SECRET: 'short' }, /JWT_SECRET must be at least 32/));

test('refuses to start without SERVICE_API_KEY', () =>
    refusesToStart({ ...valid(), SERVICE_API_KEY: undefined }, /SERVICE_API_KEY is not set/));

test('refuses an empty database without ADMIN_USERNAME and ADMIN_PASSWORD', () =>
    refusesToStart({ ...valid(), ADMIN_PASSWORD: undefined }, /Set ADMIN_USERNAME and ADMIN_PASSWORD/));

test('refuses admin123 as the first admin password', () =>
    refusesToStart({ ...valid(), ADMIN_PASSWORD: 'admin123' }, /at least 12 characters/));

test('refuses CORS origins that are too wide or can never match', async () => {
    for (const CORS_ORIGIN of ['*', 'http://localhost:5173/', 'localhost:5173', 'null']) {
        await refusesToStart({ ...valid(), CORS_ORIGIN }, /CORS_ORIGIN must list exact origins/);
    }
});

test('refuses the same value for both secrets', () => {
    const shared = secret();
    return refusesToStart({ ...valid(), JWT_SECRET: shared, SERVICE_API_KEY: shared }, /must be different/);
});

test('refuses an invalid port', () =>
    refusesToStart({ ...valid(), PORT: '39x' }, /PORT must be a number/));

test('refuses an unclear proxy setting', () =>
    refusesToStart({ ...valid(), TRUST_PROXY: 'true' }, /TRUST_PROXY must be the number/));

test('fails with an error code when the database cannot be opened', () =>
    refusesToStart({ ...valid(), DB_PATH: path.join(os.tmpdir(), 'synguard-no-such-folder', 'x.db') }, /Cannot open the database/));

function recover(env, id, password) {
    const run = spawnSync(process.execPath, [path.join(__dirname, '..', 'server.js'), 'recover-account', String(id)], {
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env },
        input: password + '\n', encoding: 'utf8', timeout: 10000,
    });
    assert.ifError(run.error);
    assert.ok(!(run.stdout + run.stderr).includes(password));
    return run.status;
}

test('pre-auth accounts require local recovery, even after restart', async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'synguard-old-db-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const DB_PATH = path.join(dir, 'old.db');
    const db = new sqlite3.Database(DB_PATH);
    const hash = await bcrypt.hash('admin123', 4);
    await new Promise((resolve, reject) => db.exec(
        `CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, role TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
         INSERT INTO users (username, password, role) VALUES ('admin', '${hash}', 'admin'), ('operator', '${hash}', 'user');`,
        (err) => (err ? reject(err) : resolve()),
    ));
    await new Promise((resolve) => db.close(resolve));

    const env = { ...valid(), DB_PATH };
    const server = await startServer(env);
    try {
        assert.match(server.log(), /\[SECURITY\] Locked legacy account/);
        assert.equal((await server.login({ username: 'admin', password: 'admin123' })).status, 401);
        assert.equal((await server.login({ username: 'operator', password: 'admin123' })).status, 401);
        assert.equal(recover(env, 1, 'short-pw'), 1);
    } finally {
        await server.stop();
    }

    const restarted = await startServer(env);
    try {
        const password = secret();
        const lockedToken = jwt.sign({ id: 1, v: 1 }, env.JWT_SECRET, { expiresIn: '1h' });
        const me = token => restarted.request('GET', '/api/users/me', { token });
        assert.equal((await me(lockedToken)).status, 401);
        assert.equal(recover(env, 1, password), 0);
        assert.equal(recover(env, 1, secret()), 1, 'cannot reset an unlocked account');
        assert.equal((await me(lockedToken)).status, 401);
        assert.equal((await restarted.login({ username: 'admin', password: 'admin123' })).status, 401);
        const token = await restarted.tokenFor({ username: 'admin', password });
        assert.equal((await me(token)).status, 200);
        const audit = (await restarted.request('GET', '/api/audit-log', { token })).json;
        assert.ok(audit.some(item => item.action === 'account_recovered' && item.target === 'admin'));
        assert.ok(!JSON.stringify(audit).includes(password));
    } finally {
        await restarted.stop();
    }
});

test('published default stays locked on previously upgraded DBs and cannot count as the last admin', async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'synguard-migrated-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const env = { ...valid(), DB_PATH: path.join(dir, 'test.db') };
    const old = await startServer(env);
    const hash = await bcrypt.hash('admin123', 4);
    try {
        await old.sql(`ALTER TABLE users DROP COLUMN reset_required;
            INSERT INTO users (username, password, role) VALUES ('oldadmin', '${hash}', 'admin');`);
    } finally { await old.stop(); }
    const server = await startServer(env);
    try {
        const token = await server.tokenFor(ADMIN);
        assert.equal((await server.login({ username: 'oldadmin', password: 'admin123' })).status, 401);
        assert.equal((await server.request('DELETE', '/api/users/1', { token })).status, 400);
        assert.equal((await server.request('DELETE', '/api/users/2', { token })).status, 200);
    } finally { await server.stop(); }
});

test('incidents of an older database stay readable and new ones can be added', async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'synguard-old-incidents-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const env = { ...valid(), DB_PATH: path.join(dir, 'test.db') };
    const old = await startServer(env);
    try {
        await old.sql(`DROP TABLE incidents; CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, source_ip TEXT, attack_type TEXT, severity TEXT, detection_time TEXT,
            probability REAL, user_id INTEGER, FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL);
            INSERT INTO incidents (source_ip) VALUES ('10.0.0.6'), ('10.0.0.7');`);
    } finally { await old.stop(); }
    const server = await startServer(env);
    try {
        assert.equal((await server.report({ events: [attack()] })).status, 200);
        const rows = (await server.request('GET', '/api/incidents', { token: await server.tokenFor(ADMIN) })).json;
        assert.deepEqual(rows.map((r) => r.source_ip), ['10.0.0.4', '10.0.0.7', '10.0.0.6']);
    } finally { await server.stop(); }
});

test('listens on one address only, which can be chosen', async () => {
    // The whole network 127.0.0.0/8 belongs to this computer, so nothing is opened to the outside
    const reachable = (server, address) => fetch(`http://${address}:${new URL(server.url).port}`, { signal: AbortSignal.timeout(2000) })
        .then(() => true, () => false);
    const [byDefault, chosen] = await Promise.all([startServer(), startServer({ LISTEN_ADDRESS: '127.0.0.2' })]);
    try {
        assert.deepEqual([await reachable(byDefault, '127.0.0.1'), await reachable(byDefault, '127.0.0.2')], [true, false]);
        assert.deepEqual([await reachable(chosen, '127.0.0.1'), await reachable(chosen, '127.0.0.2')], [false, true]);
    } finally { await Promise.all([byDefault.stop(), chosen.stop()]); }
});

test('creates the first admin without printing the password', async () => {
    const server = await startServer();
    try {
        assert.equal((await server.login(ADMIN)).json.role, 'admin');
        assert.equal((await server.login({ username: 'admin', password: 'admin123' })).status, 401);
        assert.ok(!server.log().includes(ADMIN.password));
        assert.doesNotMatch(server.log(), /\[SECURITY\]/);
    } finally {
        await server.stop();
    }
});
