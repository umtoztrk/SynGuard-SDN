const test = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcrypt');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const sqlite3 = require('sqlite3');
const { ADMIN, secret, runUntilExit, startServer } = require('./helpers');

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

test('warns about an old database that still has admin123', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'synguard-old-db-'));
    const DB_PATH = path.join(dir, 'old.db');
    const db = new sqlite3.Database(DB_PATH);
    const hash = await bcrypt.hash('admin123', 4);
    await new Promise((resolve, reject) => db.exec(
        `CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, role TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
         INSERT INTO users (username, password, role) VALUES ('admin', '${hash}', 'admin');`,
        (err) => (err ? reject(err) : resolve()),
    ));
    await new Promise((resolve) => db.close(resolve));

    const server = await startServer({ DB_PATH });
    try {
        assert.match(server.log(), /\[SECURITY\] Admin "admin" still uses the default password/);
        const token = await server.tokenFor({ username: 'admin', password: 'admin123' });
        const body = { oldPassword: 'admin123', newPassword: 'a-much-better-password' };
        assert.equal((await server.request('POST', '/api/users/change-password', { token, body })).status, 200);
    } finally {
        await server.stop();
    }

    const restarted = await startServer({ DB_PATH });
    try {
        assert.doesNotMatch(restarted.log(), /\[SECURITY\]/);
    } finally {
        await restarted.stop();
        fs.rmSync(dir, { recursive: true, force: true });
    }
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
