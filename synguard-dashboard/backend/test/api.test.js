const { test, before, after, describe } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { ADMIN, secret, startServer } = require('./helpers');

const USER = { username: 'operator', password: 'operator-password-1' };
const DETECTION = { src_ip: '10.0.0.4', status: 'DDoS (DROP)', probability: 0.97, detection_time: '5.1 ms' };

let server, adminToken, userToken, userId;

before(async () => {
    server = await startServer();
    adminToken = await server.tokenFor(ADMIN);
    const created = await server.request('POST', '/api/users', { token: adminToken, body: { ...USER, role: 'user' } });
    assert.equal(created.status, 200, created.text);
    userId = created.json.id;
    userToken = await server.tokenFor(USER);
});
after(() => server.stop());

const PROTECTED = [
    ['GET', '/api/users'],
    ['POST', '/api/users', { username: 'intruder', password: 'intruder-password', role: 'admin' }],
    ['DELETE', '/api/users/1'],
    ['GET', '/api/users/me'],
    ['POST', '/api/users/change-password', { username: 'root', oldPassword: 'x', newPassword: 'another-password' }],
    ['GET', '/api/incidents'],
];
const ADMIN_ONLY = PROTECTED.slice(0, 3);

describe('authentication (401)', () => {
    const sign = (payload, key, options) => jwt.sign({ id: 1, role: 'admin', username: ADMIN.username, ...payload }, key, options);
    const b64 = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

    const badTokens = {
        'no token': () => undefined,
        'garbage': () => 'not.a.token',
        'signed with another secret': () => sign({}, secret(), { expiresIn: '1h' }),
        'signed with the secret from git history': () => sign({}, 'synguard-super-secret-key-123', { expiresIn: '1h' }),
        'expired': () => sign({}, server.jwtSecret, { expiresIn: -1 }),
        'alg "none"': () => `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ id: 1, role: 'admin' })}.`,
        'other HMAC algorithm': () => sign({}, server.jwtSecret, { expiresIn: '1h', algorithm: 'HS512' }),
        'account does not exist': () => sign({ id: 9999 }, server.jwtSecret, { expiresIn: '1h' }),
    };

    for (const [name, makeToken] of Object.entries(badTokens)) {
        test(`${name} is rejected by every protected endpoint`, async () => {
            for (const [method, route, body] of PROTECTED) {
                const res = await server.request(method, route, { token: makeToken(), body });
                assert.equal(res.status, 401, `${method} ${route}`);
            }
        });
    }

    test('the Bearer scheme is required', async () => {
        const res = await server.request('GET', '/api/users', { headers: { Authorization: `Basic ${adminToken}` } });
        assert.equal(res.status, 401);
    });
});

describe('authorization', () => {
    test('a normal user gets 403 on user management', async () => {
        for (const [method, route, body] of ADMIN_ONLY) {
            const res = await server.request(method, route, { token: userToken, body });
            assert.equal(res.status, 403, `${method} ${route}`);
        }
    });

    test('a role claimed in the token does not override the database', async () => {
        const token = jwt.sign({ id: userId, role: 'admin', username: USER.username }, server.jwtSecret, { expiresIn: '1h' });
        assert.equal((await server.request('GET', '/api/users', { token })).status, 403);
    });

    test('a normal user can read incidents and their own record only', async () => {
        assert.equal((await server.request('GET', '/api/incidents', { token: userToken })).status, 200);
        const me = await server.request('GET', '/api/users/me', { token: userToken });
        assert.deepEqual([me.status, me.json.username, me.json.role], [200, USER.username, 'user']);
        assert.ok(!('password' in me.json));
    });

    test('an admin can list, add and delete users', async () => {
        const body = { username: 'temporary', password: 'temporary-password', role: 'user' };
        const created = await server.request('POST', '/api/users', { token: adminToken, body });
        assert.equal(created.status, 200, created.text);

        const list = await server.request('GET', '/api/users', { token: adminToken });
        assert.ok(list.json.some((u) => u.username === 'temporary'));
        assert.ok(!list.text.includes('$2b$'), 'password hashes must not be returned');

        const token = await server.tokenFor(body);
        assert.equal((await server.request('GET', '/api/users/me', { token })).status, 200);
        assert.equal((await server.request('DELETE', `/api/users/${created.json.id}`, { token: adminToken })).status, 200);
        assert.equal((await server.request('GET', '/api/users/me', { token })).status, 401, 'token of a deleted user');
    });

    test('the last admin cannot be deleted', async () => {
        assert.equal((await server.request('DELETE', '/api/users/1', { token: adminToken })).status, 400);
    });

    test('two admins deleted at the same time leave one', async () => {
        const body = { username: 'second-admin', password: 'second-admin-password', role: 'admin' };
        const own = await startServer(); // separate server, because this may remove its first admin
        try {
            const token = await own.tokenFor(ADMIN);
            const other = (await own.request('POST', '/api/users', { token, body })).json.id;
            await Promise.all([1, other].map((id) => own.request('DELETE', `/api/users/${id}`, { token })));
            const logins = await Promise.all([own.login(ADMIN), own.login(body)]);
            assert.equal(logins.filter((r) => r.status === 200).length, 1);
        } finally {
            await own.stop();
        }
    });
});

describe('password change', () => {
    const change = (token, body) => server.request('POST', '/api/users/change-password', { token, body });

    test('affects the user in the token, not a username in the request', async () => {
        const newPassword = 'operator-password-2';
        const res = await change(userToken, { username: ADMIN.username, oldPassword: USER.password, newPassword });
        assert.equal(res.status, 200, res.text);
        assert.equal((await server.login({ ...USER, password: newPassword })).status, 200);
        assert.equal((await server.login(USER)).status, 401, 'old password');
        assert.equal((await server.login(ADMIN)).status, 200, 'admin password must be untouched');
        await change(userToken, { oldPassword: newPassword, newPassword: USER.password });
    });

    test('needs the current password and a strong new one', async () => {
        assert.equal((await change(userToken, { oldPassword: 'wrong', newPassword: 'long-enough-password' })).status, 400);
        assert.equal((await change(userToken, { oldPassword: USER.password, newPassword: 'short' })).status, 400);
        assert.equal((await change(userToken, {})).status, 400);
    });
});

describe('service key on /api/traffic-log', () => {
    const post = (headers, body = DETECTION) => server.request('POST', '/api/traffic-log', { body, headers });

    test('a missing or wrong key is rejected, and so is an admin token', async () => {
        assert.equal((await post({})).status, 401);
        assert.equal((await post({ 'X-Service-Key': secret() })).status, 401);
        assert.equal((await post({ Authorization: `Bearer ${adminToken}` })).status, 401);
        assert.deepEqual((await server.request('GET', '/api/incidents', { token: adminToken })).json, []);
    });

    test('the right key stores an incident', async () => {
        assert.equal((await post({ 'X-Service-Key': server.serviceKey })).status, 200);
        const { json } = await server.request('GET', '/api/incidents', { token: userToken });
        assert.equal(json[0].source_ip, DETECTION.src_ip);
    });

    test('malformed detections are rejected even with the right key', async () => {
        const headers = { 'X-Service-Key': server.serviceKey };
        for (const change of [{ src_ip: 'not-an-ip' }, { status: undefined }, { probability: 5 }, { probability: '1' }, { detection_time: {} }]) {
            assert.equal((await post(headers, { ...DETECTION, ...change })).status, 400, JSON.stringify(change));
        }
    });
});

describe('input validation', () => {
    const add = (change) => server.request('POST', '/api/users', {
        token: adminToken, body: { username: 'valid-name', password: 'valid-password', role: 'user', ...change },
    });

    test('bad new users are rejected', async () => {
        const bad = [
            { username: 'ab' }, { username: '<script>' }, { username: undefined }, { username: ['a'] }, { username: ADMIN.username },
            { password: 'short' }, { password: undefined }, { password: 'x'.repeat(73) }, { role: 'root' }, { role: undefined },
        ];
        for (const change of bad) assert.equal((await add(change)).status, 400, JSON.stringify(change));
    });

    test('login without a password answers 400 and does not stop the server', async () => {
        assert.equal((await server.login({ username: ADMIN.username })).status, 400);
        assert.equal((await server.request('POST', '/api/login')).status, 400);
        assert.ok(server.isRunning());
    });

    test('errors do not reveal file paths', async () => {
        const res = await fetch(`${server.url}/api/login`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{broken',
        });
        assert.equal(res.status, 400);
        assert.doesNotMatch(await res.text(), /node_modules|\.js/);
    });

    test('login gives the same answer for unknown users and wrong passwords', async () => {
        const unknown = await server.login({ username: 'nobody', password: 'wrong-password' });
        const wrong = await server.login({ username: ADMIN.username, password: 'wrong-password' });
        assert.deepEqual([unknown.status, unknown.text], [wrong.status, wrong.text]);
    });
});

describe('CORS', () => {
    const originHeader = async (origin) =>
        (await server.request('GET', '/api/incidents', { headers: { Origin: origin } })).headers.get('access-control-allow-origin');

    test('only the dashboard origin is allowed', async () => {
        assert.equal(await originHeader('http://localhost:5173'), 'http://localhost:5173');
        assert.equal(await originHeader('https://evil.example'), null);
    });
});

describe('rate limiting', () => {
    test('the 11th failed login is blocked, on every login route, for that account only', async () => {
        const own = await startServer();
        try {
            for (let i = 0; i < 10; i += 1) {
                assert.equal((await own.login({ username: ADMIN.username, password: `guess-${i}` })).status, 401);
            }
            for (const route of ['/api/login', '/api/admin/login', '/api/auth/login']) {
                assert.equal((await own.request('POST', route, { body: ADMIN })).status, 429, route);
            }
            assert.equal((await own.login({ username: 'someone-else', password: 'x' })).status, 401);
        } finally {
            await own.stop();
        }
    });
});
