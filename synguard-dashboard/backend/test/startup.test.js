const test = require('node:test');
const assert = require('node:assert/strict');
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

test('refuses to open CORS to every website', () =>
    refusesToStart({ ...valid(), CORS_ORIGIN: '*' }, /CORS_ORIGIN must list exact origins/));

test('creates the first admin without printing the password', async () => {
    const server = await startServer();
    try {
        assert.equal((await server.login(ADMIN)).json.role, 'admin');
        assert.equal((await server.login({ username: 'admin', password: 'admin123' })).status, 401);
        assert.ok(!server.log().includes(ADMIN.password));
    } finally {
        await server.stop();
    }
});
