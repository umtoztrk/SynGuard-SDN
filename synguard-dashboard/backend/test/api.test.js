const { test, before, after, beforeEach, afterEach, describe } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { ADMIN, secret, startServer } = require('./helpers');

const USER = { username: 'operator', password: 'operator-password-1' };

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
    ['GET', '/api/audit-log'],
    ['POST', '/api/users', { username: 'intruder', password: 'intruder-password', role: 'admin' }],
    ['DELETE', '/api/users/1'],
    ['GET', '/api/users/me'],
    ['POST', '/api/users/change-password', { username: 'root', oldPassword: 'x', newPassword: 'another-password' }],
    ['GET', '/api/incidents'],
    ['POST', '/api/logout'],
];
const ADMIN_ONLY = PROTECTED.slice(0, 4);

describe('authentication (401)', () => {
    const sign = (payload, key, options) => jwt.sign({ id: 1, role: 'admin', username: ADMIN.username, v: 0, ...payload }, key, options);
    const b64 = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

    const badTokens = {
        'no token': () => undefined,
        'garbage': () => 'not.a.token',
        'signed with another secret': () => sign({}, secret(), { expiresIn: '1h' }),
        'signed with the secret from git history': () => sign({}, 'synguard-super-secret-key-123', { expiresIn: '1h' }),
        'expired': () => sign({}, server.jwtSecret, { expiresIn: -1 }),
        'alg "none"': () => `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ id: 1, role: 'admin', v: 0 })}.`,
        'other HMAC algorithm': () => sign({}, server.jwtSecret, { expiresIn: '1h', algorithm: 'HS512' }),
        'without a token version': () => sign({ v: undefined }, server.jwtSecret, { expiresIn: '1h' }),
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

    test('a correct token made the same way is accepted', async () => {
        const token = sign({}, server.jwtSecret, { expiresIn: '1h' });
        assert.equal((await server.request('GET', '/api/users', { token })).status, 200);
    });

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
        const token = jwt.sign({ id: userId, role: 'admin', username: USER.username, v: 0 }, server.jwtSecret, { expiresIn: '1h' });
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
        userToken = (await change(res.json.token, { oldPassword: newPassword, newPassword: USER.password })).json.token;
    });

    test('ends all other sessions of the account, but not those of others', async () => {
        const thisBrowser = await server.tokenFor(USER);
        const otherBrowser = await server.tokenFor(USER);
        const me = async (token) => (await server.request('GET', '/api/users/me', { token })).status;

        const res = await change(thisBrowser, { oldPassword: USER.password, newPassword: 'operator-password-3' });
        assert.deepEqual([await me(otherBrowser), await me(thisBrowser), await me(res.json.token)], [401, 401, 200]);
        assert.equal(await me(adminToken), 200);
        userToken = (await change(res.json.token, { oldPassword: 'operator-password-3', newPassword: USER.password })).json.token;
    });

    test('of two changes at the same time only one succeeds', async () => {
        const own = await startServer();
        try {
            const token = await own.tokenFor(ADMIN);
            const passwords = ['first-new-password', 'second-new-password'];
            const results = await Promise.all(passwords.map((newPassword) => own.request('POST', '/api/users/change-password', {
                token, body: { oldPassword: ADMIN.password, newPassword },
            })));
            assert.deepEqual(results.map((r) => r.status).sort(), [200, 409]);
            const winner = results.findIndex((r) => r.status === 200);
            assert.equal((await own.request('GET', '/api/users/me', { token: results[winner].json.token })).status, 200);
            assert.equal((await own.login({ username: ADMIN.username, password: passwords[winner] })).status, 200);
        } finally {
            await own.stop();
        }
    });

    test('needs the current password and a strong new one', async () => {
        assert.equal((await change(userToken, { oldPassword: 'wrong', newPassword: 'long-enough-password' })).status, 400);
        assert.equal((await change(userToken, { oldPassword: USER.password, newPassword: 'short' })).status, 400);
        assert.equal((await change(userToken, {})).status, 400);
    });
});

describe('audit log', () => {
    test('records a wrong current password', async () => {
        const token = await server.tokenFor(USER);
        await server.request('POST', '/api/users/change-password', { token, body: { oldPassword: 'wrong', newPassword: 'long-enough-password' } });
        const { json } = await server.request('GET', '/api/audit-log', { token: adminToken });
        assert.deepEqual([json[0].action, json[0].actor], ['password_change_failed', USER.username]);
    });

    test('a failed write is logged and does not stop the login or the server', async () => {
        const res = await server.withLockedDatabase(async () => {
            const login = await server.login(USER);
            await new Promise((resolve) => setTimeout(resolve, 1500)); // until SQLite gives up waiting
            return login;
        }, 'IMMEDIATE');
        assert.equal(res.status, 200);
        assert.ok(server.isRunning());
        assert.match(server.log(), /Audit entry could not be stored yet: login/);
        // It has waited, and is stored together with the next one
        const token = await server.tokenFor(ADMIN);
        const entries = (await server.request('GET', '/api/audit-log', { token })).json;
        assert.deepEqual(entries.slice(0, 2).map((e) => [e.action, e.actor]), [['login', ADMIN.username], ['login', USER.username]]);
        assert.ok(Date.parse(entries[0].timestamp) - Date.parse(entries[1].timestamp) > 1000, 'with the time of the action');
    });

    test('is returned in pages of 200, newest first', async () => {
        const own = await startServer();
        try {
            const row = (n) => `('2026-01-01T00:00:00Z', 'entry_${n}')`;
            await own.sql(`INSERT INTO audit_log (timestamp, action) VALUES ${Array.from({ length: 250 }, (_, n) => row(n)).join(',')}`);
            const token = await own.tokenFor(ADMIN);
            const page = async (query) => (await own.request('GET', `/api/audit-log${query}`, { token }));
            const first = (await page('')).json;
            assert.deepEqual([first.length, first[0].action, first[1].action], [200, 'login', 'entry_249']);
            const second = (await page(`?before=${first[199].id}`)).json;
            assert.deepEqual([second.length, second[0].id, second.at(-1).action], [51, first[199].id - 1, 'entry_0']);
            assert.equal((await page('?before=x')).status, 400);
        } finally {
            await own.stop();
        }
    });

    test('records logins and account changes without passwords', async () => {
        const own = await startServer();
        try {
            const token = await own.tokenFor(ADMIN);
            const body = { username: 'temporary', password: 'temporary-password', role: 'user' };
            const { json } = await own.request('POST', '/api/users', { token, body });
            await own.login({ username: ADMIN.username, password: 'wrong-password' });
            await own.login({ username: 'typed-password-here', password: 'x' });
            await own.request('DELETE', `/api/users/${json.id}`, { token });
            const changed = await own.request('POST', '/api/users/change-password', {
                token, body: { oldPassword: ADMIN.password, newPassword: 'a-new-admin-password' },
            });

            const log = await own.request('GET', '/api/audit-log', { token: changed.json.token });
            assert.deepEqual(log.json.map((e) => [e.action, e.actor, e.target]).reverse(), [
                ['login', ADMIN.username, null],
                ['user_created', ADMIN.username, 'temporary (user)'],
                ['login_failed', null, ADMIN.username],
                ['login_failed', null, '(unknown user)'],
                ['user_deleted', ADMIN.username, 'temporary (user)'],
                ['password_changed', ADMIN.username, null],
            ]);
            assert.ok(log.json.every((e) => e.address.includes('127.0.0.1') && Date.parse(e.timestamp)));
            for (const text of [ADMIN.password, body.password, 'wrong-password', 'typed-password-here', 'a-new-admin-password']) {
                assert.ok(!log.text.includes(text));
            }
        } finally {
            await own.stop();
        }
    });
});

describe('logout', () => {
    const me = async (token) => (await server.request('GET', '/api/users/me', { token })).status;
    const logout = async (token) => (await server.request('POST', '/api/logout', { token })).status;

    test('ends this login on the server, but no other login of the account', async () => {
        // Logged in within the same second, so only the ID of the login tells the two tokens apart
        const [here, elsewhere] = await Promise.all([server.tokenFor(USER), server.tokenFor(USER)]);
        assert.equal(await logout(here), 200);
        assert.deepEqual([await me(here), await me(elsewhere), await logout(here)], [401, 200, 401]);
        const { json } = await server.request('GET', '/api/audit-log', { token: adminToken });
        assert.ok(json.some((e) => e.action === 'logout' && e.actor === USER.username));
    });

    test('also works with a token from an older version', async () => {
        const old = jwt.sign({ id: 1, v: 0 }, server.jwtSecret, { expiresIn: '1h' });
        const other = jwt.sign({ id: 1, v: 0 }, server.jwtSecret, { expiresIn: '2h' });
        assert.deepEqual([await me(old), await logout(old), await me(old)], [200, 200, 401]);
        assert.deepEqual([await me(other), await me(adminToken)], [200, 200], 'only this one has ended');
    });

    test('a second logout does not revive the first one', async () => {
        const tokens = await Promise.all([1, 2, 3].map(() => server.tokenFor(USER)));
        assert.deepEqual(await Promise.all(tokens.slice(0, 2).map(logout)), [200, 200]);
        assert.deepEqual(await Promise.all(tokens.map(me)), [401, 401, 200]);
    });

    test('forgets ended logins when their token has expired anyway', async () => {
        await server.sql("INSERT INTO ended_sessions VALUES ('long-gone', 1000)");
        await logout(await server.tokenFor(USER));
        await server.sql("INSERT INTO ended_sessions VALUES ('long-gone', 1000)"); // fails if it is still there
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

    test('very long login fields are rejected', async () => {
        assert.equal((await server.login({ username: 'x'.repeat(257), password: 'x' })).status, 400);
        assert.equal((await server.login({ username: 'x', password: 'x'.repeat(1025) })).status, 400);
    });

    test('errors do not reveal file paths', async () => {
        const res = await fetch(`${server.url}/api/login`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{broken',
        });
        assert.equal(res.status, 400);
        assert.doesNotMatch(await res.text(), /node_modules|\.js/);
    });

    test('an internal error is answered without details and logged on the server', async () => {
        const res = await server.withLockedDatabase(() => server.request('GET', '/api/incidents', { token: adminToken }));
        assert.deepEqual([res.status, res.json.error], [500, 'Internal server error.']);
        assert.doesNotMatch(res.text, /SQLITE/);
        assert.match(server.log(), /SQLITE_BUSY/);
    });

    test('security headers are set', async () => {
        const { headers } = await server.request('GET', '/');
        assert.equal(headers.get('x-content-type-options'), 'nosniff');
        assert.ok(headers.get('content-security-policy'));
        assert.equal(headers.get('x-powered-by'), null);
    });

    test('login gives the same answer for unknown users and wrong passwords', async () => {
        const unknown = await server.login({ username: 'nobody', password: 'wrong-password' });
        const wrong = await server.login({ username: ADMIN.username, password: 'wrong-password' });
        assert.deepEqual([unknown.status, unknown.text], [wrong.status, wrong.text]);
    });

    test('login does the same work for unknown users, so timing does not reveal them', async () => {
        const own = await startServer();
        try {
            const median = async (username) => {
                const times = [];
                for (let i = 0; i < 5; i += 1) {
                    const start = performance.now();
                    await own.login({ username, password: 'wrong-password' });
                    times.push(performance.now() - start);
                }
                return times.sort((a, b) => a - b)[2];
            };
            const known = await median(ADMIN.username);
            const unknown = await median('nobody');
            // Without the extra bcrypt call "unknown" takes only a few percent of "known".
            assert.ok(unknown > known * 0.4, `known ${known.toFixed(1)} ms, unknown ${unknown.toFixed(1)} ms`);
        } finally {
            await own.stop();
        }
    });
});

describe('CORS', () => {
    const originHeader = async (origin) =>
        (await server.request('GET', '/api/incidents', { headers: { Origin: origin } })).headers.get('access-control-allow-origin');

    test('only the dashboard origin is allowed', async () => {
        assert.equal(await originHeader('http://localhost:5173'), 'http://localhost:5173');
        assert.equal(await originHeader('http://127.0.0.1:5173'), 'http://127.0.0.1:5173');
        assert.equal(await originHeader('https://evil.example'), null);
    });
});

describe('client address', () => {
    const failFrom = (server, address) => server.request('POST', '/api/login', {
        body: { username: ADMIN.username, password: 'wrong-password' }, headers: { 'X-Forwarded-For': address },
    });

    test('X-Forwarded-For does not help an attacker to avoid the limit by default', async () => {
        const own = await startServer();
        try {
            for (let i = 0; i < 10; i += 1) await failFrom(own, `198.51.100.${i}`);
            assert.equal((await failFrom(own, '198.51.100.99')).status, 429);
        } finally {
            await own.stop();
        }
    });

    test('behind one proxy each client has its own limit', async () => {
        const own = await startServer({ TRUST_PROXY: '1' });
        try {
            for (let i = 0; i < 10; i += 1) await failFrom(own, '198.51.100.1');
            assert.equal((await failFrom(own, '198.51.100.1')).status, 429);
            assert.equal((await failFrom(own, '198.51.100.2')).status, 401);
            // The proxy appends the real address; whatever the client wrote before it is ignored.
            assert.equal((await failFrom(own, '203.0.113.5, 198.51.100.1')).status, 429);
        } finally {
            await own.stop();
        }
    });
});

describe('rate limiting', () => {
    let own;
    beforeEach(async () => { own = await startServer(); });
    afterEach(() => own.stop());

    test('the 11th failed login is blocked, on every login route, for that account only', async () => {
        for (let i = 0; i < 10; i += 1) {
            assert.equal((await own.login({ username: ADMIN.username, password: `guess-${i}` })).status, 401);
        }
        for (const route of ['/api/login', '/api/admin/login', '/api/auth/login']) {
            assert.equal((await own.request('POST', route, { body: ADMIN })).status, 429, route);
        }
        assert.equal((await own.login({ username: 'someone-else', password: 'x' })).status, 401);
    });

    test('one address cannot try a password on more than 50 accounts', async () => {
        const tries = Array.from({ length: 50 }, (_, i) => own.login({ username: `account-${i}`, password: 'Summer2026!' }));
        assert.ok((await Promise.all(tries)).every((r) => r.status === 401));
        assert.equal((await own.login({ username: 'account-51', password: 'Summer2026!' })).status, 429);
    });

    test('successful logins are not limited', async () => {
        for (let i = 0; i < 12; i += 1) assert.equal((await own.login(ADMIN)).status, 200);
    });

    test('requests that are not a login attempt cannot lock anyone out', async () => {
        // The first kind can be sent by any website the user visits (no CORS preflight).
        const junk = [
            { headers: { 'Content-Type': 'text/plain' }, body: 'x' },
            { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: [ADMIN.username], password: 'x' }) },
            { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: ADMIN.username }) },
        ];
        for (let i = 0; i < 60; i += 1) {
            assert.equal((await fetch(`${own.url}/api/login`, { method: 'POST', ...junk[i % junk.length] })).status, 400);
        }
        assert.equal((await own.login(ADMIN)).status, 200);
    });

    test('guessing the current password through password change is limited', async () => {
        const token = await own.tokenFor(ADMIN);
        const change = (oldPassword) => own.request('POST', '/api/users/change-password', {
            token, body: { oldPassword, newPassword: 'another-long-password' },
        });
        for (let i = 0; i < 10; i += 1) assert.equal((await change(`guess-${i}`)).status, 400);
        assert.equal((await change(ADMIN.password)).status, 429);
    });
});
