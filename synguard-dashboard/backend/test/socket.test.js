const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { io } = require('socket.io-client');
const { ADMIN, secret, startServer } = require('./helpers');

const DETECTION = { src_ip: '10.0.0.4', status: 'DDoS (DROP)', probability: 0.97, detection_time: '5.1 ms', packets_per_second: 45000.4 };
const USER = { username: 'operator', password: 'operator-password-1', role: 'user' };
const open = [];

let server, adminToken;

before(async () => {
    server = await startServer();
    adminToken = await server.tokenFor(ADMIN);
});
after(async () => {
    open.forEach((socket) => socket.close());
    await server.stop();
});

function connect(token, options = {}) {
    const socket = io(server.url, { auth: token ? { token } : {}, reconnection: false, forceNew: true, ...options });
    open.push(socket);
    return new Promise((resolve) => {
        socket.on('connect', () => resolve({ socket }));
        socket.on('connect_error', (err) => resolve({ error: err.message }));
    });
}
const next = (socket, event) => new Promise((resolve) => socket.once(event, resolve));
const detect = () => server.request('POST', '/api/traffic-log', { body: DETECTION, headers: { 'X-Service-Key': server.serviceKey } });
const latestIncident = async () => (await server.request('GET', '/api/incidents', { token: adminToken })).json[0];

test('connections without a valid token are refused on both transports', async () => {
    const expired = jwt.sign({ id: 1, v: 0 }, server.jwtSecret, { expiresIn: -1 });
    const forged = jwt.sign({ id: 1, role: 'admin', v: 0 }, secret(), { expiresIn: '1h' });
    for (const token of [undefined, 'garbage', expired, forged]) {
        for (const transports of [['polling'], ['websocket']]) {
            assert.equal((await connect(token, { transports })).error, 'unauthorized');
        }
    }
});

test('other websites are refused even with a valid token', async () => {
    for (const transports of [['polling'], ['websocket']]) {
        const { socket } = await connect(adminToken, { transports, extraHeaders: { Origin: 'https://evil.example' } });
        assert.equal(socket, undefined);
    }
});

test('the CORS header of the socket endpoint names the dashboard, not every website', async () => {
    const handshake = (Origin) => fetch(`${server.url}/socket.io/?EIO=4&transport=polling`, { headers: { Origin } });
    const allowed = await handshake('http://localhost:5173');
    assert.equal(allowed.headers.get('access-control-allow-origin'), 'http://localhost:5173');
    assert.equal((await handshake('https://evil.example')).status, 403);
});

test('a database problem during the handshake is reported without details', async () => {
    const { error } = await server.withLockedDatabase(() => connect(adminToken));
    assert.equal(error, 'unavailable');
    assert.ok((await connect(adminToken)).socket, 'connecting again works');
});

test('a logged-in user receives live alerts', async () => {
    const { socket } = await connect(adminToken);
    const events = Promise.all(['traffic-update', 'terminal-event', 'xai-alert'].map((name) => next(socket, name)));
    assert.equal((await detect()).status, 200);
    const [traffic, , alert] = await events;
    assert.equal(traffic.status, 'DROP');
    assert.equal(traffic.packetFlow, 45000, 'the measured value, not a generated one');
    assert.equal(alert.detection_time, DETECTION.detection_time);
    assert.equal(alert.attacker_ip, DETECTION.src_ip);
});

test('normal traffic right after an attack does not remove the alert', async () => {
    const { socket } = await connect(adminToken);
    const alerts = [];
    socket.on('xai-alert', (alert) => alerts.push(alert));
    await detect();
    const normal = { ...DETECTION, src_ip: '10.0.0.1', status: 'Normal (ALLOW)', probability: 0.01 };
    const seen = next(socket, 'traffic-update');
    await server.request('POST', '/api/traffic-log', { body: normal, headers: { 'X-Service-Key': server.serviceKey } });
    await seen;
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].attacker_ip, DETECTION.src_ip);
});

test('incidents are assigned to the admin in the token, whatever the client sends', async () => {
    const { socket } = await connect(adminToken);
    socket.emit('admin-active', 999999);
    await detect();
    assert.equal((await latestIncident()).user_id, 1);

    // A normal user must not take over the on-duty role
    await server.request('POST', '/api/users', { token: adminToken, body: USER });
    await connect(await server.tokenFor(USER));
    await detect();
    assert.equal((await latestIncident()).user_id, 1);
});

test('incidents are still recorded after the on-duty admin is deleted', async () => {
    const other = { username: 'second-admin', password: 'second-admin-password', role: 'admin' };
    const { json } = await server.request('POST', '/api/users', { token: adminToken, body: other });
    const { socket } = await connect(await server.tokenFor(other));
    const closed = next(socket, 'disconnect');

    await server.request('DELETE', `/api/users/${json.id}`, { token: adminToken });
    assert.equal(await closed, 'io server disconnect');

    const before = (await latestIncident()).id;
    await detect();
    const incident = await latestIncident();
    assert.ok(incident.id > before, 'the incident must be stored');
    assert.equal(incident.user_id, null);
});

test('the socket is closed when the token expires', async () => {
    const token = jwt.sign({ id: 1, v: 0 }, server.jwtSecret, { expiresIn: 2 });
    const { socket } = await connect(token);
    assert.equal(await next(socket, 'disconnect'), 'io server disconnect');
});

test('a password change closes the sockets of that account only', async () => {
    const body = { username: 'third-admin', password: 'third-admin-password', role: 'admin' };
    await server.request('POST', '/api/users', { token: adminToken, body });
    const token = await server.tokenFor(body);
    const { socket } = await connect(token);
    const { socket: unrelated } = await connect(adminToken);
    const closed = next(socket, 'disconnect');

    const res = await server.request('POST', '/api/users/change-password', {
        token, body: { oldPassword: body.password, newPassword: 'third-admin-changed' },
    });
    assert.equal(await closed, 'io server disconnect');
    assert.equal((await connect(token)).error, 'unauthorized');
    assert.ok((await connect(res.json.token)).socket);
    assert.ok(unrelated.connected);
});

test('a browser that leaves during its password change does not keep other sockets open', async () => {
    const body = { username: 'fourth-admin', password: 'fourth-admin-password', role: 'admin' };
    await server.request('POST', '/api/users', { token: adminToken, body });
    const token = await server.tokenFor(body);
    const { socket } = await connect(token);
    const closed = next(socket, 'disconnect');

    const aborted = new AbortController();
    const request = fetch(`${server.url}/api/users/change-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ oldPassword: body.password, newPassword: 'fourth-admin-changed' }),
        signal: aborted.signal,
    });
    setTimeout(() => aborted.abort(), 40);
    await assert.rejects(request);
    assert.equal(await closed, 'io server disconnect');
});

test('the attacked server itself raises no alert and no incident', async () => {
    const { socket } = await connect(adminToken);
    const alerts = [];
    socket.on('xai-alert', (alert) => alerts.push(alert?.attacker_ip));
    const before = (await latestIncident()).id;
    const reply = { ...DETECTION, src_ip: '10.0.0.2' };
    const seen = next(socket, 'terminal-event');
    await server.request('POST', '/api/traffic-log', { body: reply, headers: { 'X-Service-Key': server.serviceKey } });
    assert.match(await seen, /10\.0\.0\.2/, 'it still appears in the log view');
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.ok(!alerts.includes('10.0.0.2'));
    assert.equal((await latestIncident()).id, before);
});

test('the alert ends when there was no attack for 10 seconds', async () => {
    const { socket } = await connect(adminToken);
    await detect();
    await new Promise((resolve) => setTimeout(resolve, 10_200));
    const alert = next(socket, 'xai-alert');
    const normal = { ...DETECTION, status: 'Normal (ALLOW)', probability: 0.01 };
    await server.request('POST', '/api/traffic-log', { body: normal, headers: { 'X-Service-Key': server.serviceKey } });
    assert.equal(await alert, null);
});
