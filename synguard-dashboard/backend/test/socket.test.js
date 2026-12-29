const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { io } = require('socket.io-client');
const { ADMIN, CONTROLLER, attack, measurement, secret, startServer } = require('./helpers');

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
    // Everything this browser receives, by name of the event
    const seen = {};
    socket.onAny((name, data) => (seen[name] ??= []).push(data));
    return new Promise((resolve) => {
        socket.on('connect', () => resolve({ socket, seen }));
        socket.on('connect_error', (err) => resolve({ error: err.message }));
    });
}
const next = (socket, event) => new Promise((resolve) => socket.once(event, resolve));
const detect = async (change) => {
    const event = attack(change);
    assert.equal((await server.report({ events: [event] })).status, 200);
    return event;
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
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
    const { socket, seen } = await connect(adminToken);
    const event = attack({ probability: 0.0021, reason: 'Above the fixed limit of 50000 packets/s' });
    const measurements = [measurement({ src_ip: '10.0.0.4', result: 'DROP', packets_per_second: 45000 })];
    const update = next(socket, 'incidents-changed');
    assert.equal((await server.report({ events: [event], measurements })).status, 200);
    await update;
    assert.deepEqual(seen['traffic-updates'], [measurements], 'the measured values, with target and switch, in one message');
    const shown = seen.attacks.at(-1).find((a) => a.event_id === event.event_id);
    assert.deepEqual([shown.attacker_ip, shown.attacker_mac, shown.target_ip], ['10.0.0.4', '00:00:00:00:00:04', '10.0.0.2']);
    assert.deepEqual([shown.probability, shown.reason, shown.decision_time], [event.probability, event.reason, '5.1 ms']);
    assert.deepEqual([shown.block, shown.stored], ['pending', true]);
    const lines = seen['terminal-events'].flat();
    assert.ok(lines.some((l) => !l.important && l.text.includes('switch 1 | 10.0.0.4 -> 10.0.0.2 | 45000 packets/s | DROP')), JSON.stringify(lines));
    assert.ok(lines.some((l) => l.important && l.text.includes('FLOOD | 10.0.0.4 -> 10.0.0.2 | block: pending | Above the fixed limit')), JSON.stringify(lines));
});

const shownIds = (seen) => seen.attacks.at(-1).map((a) => a.event_id);

test('an attack that uses the address of the lab server raises an alert like any other', async () => {
    const { seen } = await connect(adminToken);
    const event = await detect({ src_ip: '10.0.0.2', dst_ip: '10.0.0.1' });
    await sleep(100);
    assert.ok(shownIds(seen).includes(event.event_id));
});

test('a MAC selection and capacity warning retain their distinct scopes in live and archived reports', async () => {
    const { socket, seen } = await connect(adminToken);
    for (const scope of ['destination_mac', 'ingress_port', 'switch_capacity']) {
        const update = next(socket, 'incidents-changed');
        const mac = scope === 'destination_mac' ? '00:00:00:00:00:03' : null;
        const event = await detect({ kind: scope === 'switch_capacity' ? 'overload' : 'port', src_ip: null,
            src_mac: null, dst_ip: null, dst_mac: mac, ingress_port: 2, target_scope: scope, switches: ['3'] });
        await update;
        const archived = (await server.request('GET', '/api/incidents', { token: adminToken })).json;
        for (const entries of [archived, seen.attacks.at(-1)]) {
            const row = entries.find((r) => r.event_id === event.event_id);
            assert.deepEqual([row.target_scope, row.ingress_port, row.target_mac, row.switches, row.target_ip],
                [scope, 2, mac, '3', null]);
        }
    }
    socket.close();
});

test('a card policy violation reaches both the terminal and the live alert', async () => {
    const { socket, seen } = await connect(adminToken);
    const update = next(socket, 'incidents-changed');
    const event = await detect({ kind: 'forged', card_policy: true, reason: 'Card not allowed', src_ip: null, dst_ip: null });
    await update;
    const alert = seen.attacks.flat().find((a) => a.event_id === event.event_id);
    assert.ok(alert);
    assert.equal(alert.card_policy, true);
    assert.equal(alert.kind, 'forged');
    const line = seen['terminal-events'].flat().find((e) => e.text.includes(event.reason));
    assert.ok(line);
    assert.match(line.text, /CARD POLICY/);
    assert.doesNotMatch(line.text, /FORGED/);
});

test('the answers of a victim are stored, but never shown as an attack', async () => {
    const { seen } = await connect(adminToken);
    const reply = await detect({ kind: 'reply', src_ip: '10.0.0.2', dst_ip: '10.0.0.4' });
    const echo = await detect({ kind: 'echo', src_ip: '10.0.0.1' });
    await sleep(100);
    const ids = seen.attacks.flat().map((a) => a.event_id);
    assert.ok(!ids.includes(reply.event_id) && !ids.includes(echo.event_id));
    assert.equal((await latestIncident()).attack_type, 'Echo of a Flood');
});

test('a possible burst is visible in the terminal and archive without naming an attacker', async () => {
    const { socket, seen } = await connect(adminToken);
    const changed = next(socket, 'incidents-changed');
    const event = await detect({ kind: 'burst_candidate', block: 'none', probability: null, src_ip: null,
        src_mac: null, dst_ip: null, packets_per_second: null, reason: 'Possible short burst on switch 1, port 7' });
    await changed;
    const row = (await server.request('GET', '/api/incidents', { token: adminToken })).json.find((r) => r.event_id === event.event_id);
    assert.deepEqual([row.attack_type, row.severity, row.block], ['Possible Short Burst', 'INFO', 'none']);
    assert.ok(seen['terminal-events'].flat().some((line) => !line.important && line.text.includes(event.reason)));
    assert.ok(!seen.attacks.flat().some((a) => a.event_id === event.event_id));
    assert.equal((await server.report({ events: [{ ...event, block: 'installed' }] })).status, 400);
    socket.close();
});

test('a possible slow flood is a warning that everybody can read, but no attack', async () => {
    const { socket, seen } = await connect(adminToken);
    const changed = next(socket, 'incidents-changed');
    const event = await detect({ kind: 'slow_flood', block: 'none', probability: null, src_ip: '10.0.0.4', dst_ip: '10.0.0.3',
        packets_per_second: 6654, reason: 'Possible slow UDP flood from switch 4, port 2' });
    await changed;
    const row = (await server.request('GET', '/api/incidents', { token: adminToken })).json.find((r) => r.event_id === event.event_id);
    assert.deepEqual([row.attack_type, row.severity, row.block, row.source_ip, row.target_ip], ['Possible Slow Flood', 'WARNING', 'none', '10.0.0.4', '10.0.0.3']);
    assert.ok(seen['terminal-events'].flat().some((line) => line.important
        && line.text.endsWith(`WARNING | 10.0.0.4 -> 10.0.0.3 | not blocked | ${event.reason}`)));
    assert.ok(!seen.attacks.flat().some((a) => a.event_id === event.event_id));
    for (const change of [{ block: 'installed' }, { block: 'limited' }, { probability: 0.9 }]) {
        assert.equal((await server.report({ events: [{ ...event, ...change }] })).status, 400);
    }
    socket.close();
});

test('a page that is opened during an attack shows it at once', async () => {
    const event = await detect();
    const { seen } = await connect(adminToken);
    await sleep(100);
    assert.ok(seen.attacks[0].some((a) => a.event_id === event.event_id));
    assert.equal(seen['system-status'][0].state, 'live');
});

test('archive, live alarms and terminal ignore a retracted revision', async () => {
    const { socket, seen } = await connect(adminToken);
    const first = attack({ revision: 1, block: 'installed', reason: 'Outdated diagnosis' });
    const correction = { ...first, revision: 2, kind: 'reply', block: 'expired', reason: 'Only a reply' };
    const send = async (events) => {
        const changed = next(socket, 'incidents-changed');
        assert.equal((await server.report({ events })).status, 200);
        await changed;
    };
    await send([first]);
    await send([correction]);
    // A correction stored before the live state existed (for example, before a restart).
    const archived = attack({ revision: 1, block: 'installed', reason: 'Superseded before restart' });
    await server.sql(`INSERT INTO incidents (event_id, attack_type, revision, block)
                      VALUES ('${archived.event_id}', 'Reply to a Flood', 2, 'expired')`);
    const other = attack({ reason: 'Unrelated current alert' });
    await send([first, archived, other]);
    assert.ok(!shownIds(seen).includes(first.event_id));
    assert.ok(!shownIds(seen).includes(archived.event_id));
    assert.ok(shownIds(seen).includes(other.event_id));
    assert.ok(!seen['terminal-events'].flat().some((l) => l.text.includes(archived.reason)));
    assert.equal(seen['terminal-events'].flat().filter((l) => l.text.includes(first.reason)).length, 1);
    const rows = (await server.request('GET', '/api/incidents', { token: adminToken })).json;
    assert.equal(rows.find((r) => r.event_id === first.event_id).block, 'expired');
    socket.close();
});

test('news about a block reach the page', async () => {
    const event = await detect();
    const { seen } = await connect(adminToken);
    await server.report({ events: [{ ...event, block: 'installed' }] });
    await sleep(100);
    assert.equal(seen.attacks.at(-1).find((a) => a.event_id === event.event_id).block, 'installed');
    assert.ok(seen['system-status'].at(-1).active_blocks >= 1);
});

test('an attack is shown although it cannot be stored, and marked as such', async () => {
    const { seen } = await connect(adminToken);
    const event = attack();
    const state = () => seen.attacks.at(-1).find((a) => a.event_id === event.event_id)?.stored;
    const answer = await server.withLockedDatabase(() => server.report({ events: [event] }), 'IMMEDIATE');
    assert.equal(answer.status, 503);
    await sleep(100);
    assert.equal(state(), false);
    assert.equal((await server.report({ events: [event] })).status, 200);
    await sleep(100);
    assert.equal(state(), true);
});

test('incidents are assigned to an admin who is really online', async () => {
    const own = await startServer();
    const sockets = [];
    try {
        const token = await own.tokenFor(ADMIN);
        const second = { username: 'second-admin', password: 'second-admin-password', role: 'admin' };
        const { json: { id: secondId } } = await own.request('POST', '/api/users', { token, body: second });
        await own.request('POST', '/api/users', { token, body: USER });
        const join = async (t) => {
            const socket = io(own.url, { auth: { token: t }, reconnection: false, forceNew: true });
            sockets.push(socket);
            await next(socket, 'connect');
            return socket;
        };
        const assigned = async () => {
            await own.report({ events: [attack()] });
            return (await own.request('GET', '/api/incidents', { token })).json[0].user_id;
        };
        assert.equal(await assigned(), null, 'nobody is online');
        const first = await join(token);
        first.emit('admin-active', 999999); // whatever the client sends
        const other = await join(await own.tokenFor(second));
        await join(await own.tokenFor(USER)); // not an admin
        assert.equal(await assigned(), secondId);
        other.close();
        await sleep(100);
        assert.equal(await assigned(), 1, 'the second admin has left');
        const back = await join(await own.tokenFor(second));
        const closed = next(back, 'disconnect');
        await own.request('DELETE', `/api/users/${secondId}`, { token });
        assert.equal(await closed, 'io server disconnect');
        assert.equal(await assigned(), 1, 'still stored after that admin is deleted');
    } finally {
        sockets.forEach((socket) => socket.close());
        await own.stop();
    }
});

test('a logout closes all tabs of this browser and nobody else', async () => {
    const token = await server.tokenFor(ADMIN);
    const [{ socket: tab }, { socket: otherTab }, { socket: elsewhere }] = [await connect(token), await connect(token), await connect(adminToken)];
    const closed = Promise.all([next(tab, 'disconnect'), next(otherTab, 'disconnect')]);
    assert.equal((await server.request('POST', '/api/logout', { token })).status, 200);
    assert.deepEqual(await closed, ['io server disconnect', 'io server disconnect']);
    assert.equal((await connect(token)).error, 'unauthorized');
    assert.ok(elsewhere.connected);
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

test('time passes on the page also when nobody reports anything', async () => {
    const own = await startServer(); // its own server, because other tests must not send reports meanwhile
    const socket = io(own.url, { auth: { token: await own.tokenFor(ADMIN) }, reconnection: false, forceNew: true });
    try {
        const states = [];
        const attacks = [];
        socket.on('system-status', (s) => states.push(s.state));
        socket.on('attacks', (list) => attacks.push(list.length));
        await next(socket, 'connect');
        await own.report({ events: [attack({ block: 'installed' })] });
        await sleep(11_500);
        assert.deepEqual(attacks, [0, 1, 0]);
        assert.deepEqual(states.filter((s, n) => s !== states[n - 1]), ['no-data', 'live', 'no-data']);
    } finally {
        socket.close();
        await own.stop();
    }
});

test('problems of the detection are shown', async () => {
    const own = await startServer();
    const socket = io(own.url, { auth: { token: await own.tokenFor(ADMIN) }, reconnection: false, forceNew: true });
    try {
        await next(socket, 'system-status'); // the state at the moment of the connection
        for (const [change, state] of [[{ switches: 0 }, 'no-switches'], [{ oldest_measurement: 11 }, 'delayed'], [{ ai_works: false }, 'no-ai'], [{}, 'live']]) {
            const status = next(socket, 'system-status');
            await own.report({ controller: { ...CONTROLLER, ...change } });
            assert.equal((await status).state, state);
        }
    } finally {
        socket.close();
        await own.stop();
    }
});
