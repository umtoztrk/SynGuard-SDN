// The size of the archive, the audit log while the database is locked, and the state of the system
const { after, before, describe, test } = require('node:test');
const assert = require('node:assert/strict');
const sqlite3 = require('sqlite3');
const { createAudit } = require('../audit');
const { createRetention } = require('../retention');
const { limitIncidents, prepareIncidents, storeIncidents } = require('../incidents');
const { ADMIN, CONTROLLER, attack, startServer } = require('./helpers');

const quiet = async (work) => {
    const { log, error } = console;
    Object.assign(console, { log: () => {}, error: () => {} });
    try { return await work(); } finally { Object.assign(console, { log, error }); }
};

async function memoryDatabase(t) {
    const db = new sqlite3.Database(':memory:');
    t.after(() => db.close());
    const call = (name) => (sql, params = []) => new Promise((resolve, reject) => {
        db[name](sql, params, function done(err, result) { return err ? reject(err) : resolve(result ?? this); });
    });
    const [dbGet, dbAll, dbRun] = ['get', 'all', 'run'].map(call);
    await dbRun('CREATE TABLE users (id INTEGER PRIMARY KEY)');
    await dbRun('CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, action TEXT, actor TEXT, target TEXT, address TEXT)');
    await prepareIncidents({ dbAll, dbRun });
    return { dbGet, dbAll, dbRun };
}

test('the oldest incidents are deleted above the limit, those that are no attacks first', async (t) => {
    const { dbGet, dbAll, dbRun } = await memoryDatabase(t);
    const events = Array.from({ length: 30 }, (_, n) => attack({ age: 1000 - n, kind: n % 3 === 0 ? 'echo' : 'flood', src_ip: `10.0.0.${n}` }));
    await storeIncidents(dbAll, events, null);
    assert.equal(await limitIncidents(dbRun, 30), 0);
    assert.equal(await limitIncidents(dbRun, 15), 15);
    const left = (await dbAll('SELECT source_ip FROM incidents ORDER BY id')).map((row) => Number(row.source_ip.split('.')[3]));
    assert.deepEqual(left, events.map((_, n) => n).filter((n) => n % 3 !== 0).slice(5));
    assert.equal((await dbGet('SELECT count(*) AS n FROM incidents')).n, 15);
});

test('warnings are deleted after other observations and before attacks', async (t) => {
    const { dbAll, dbRun } = await memoryDatabase(t);
    const kinds = ['flood', 'slow_flood', 'echo', 'slow_flood', 'echo', 'flood'];
    await storeIncidents(dbAll, kinds.map((kind, n) => attack({ age: 100 - n, kind, src_ip: `10.0.0.${n}` })), null);
    const left = async (limit) => { await limitIncidents(dbRun, limit); return (await dbAll('SELECT source_ip FROM incidents ORDER BY id')).map((row) => Number(row.source_ip.split('.')[3])); };
    assert.deepEqual([await left(4), await left(3), await left(1)], [[0, 1, 3, 5], [0, 3, 5], [5]]);
});

test('an archive that was already larger keeps its rows, unless the operator sets a limit', async (t) => {
    for (const [limit, left] of [[null, 30], [12, 12]]) {
        const { dbGet, dbAll, dbRun } = await memoryDatabase(t);
        await storeIncidents(dbAll, Array.from({ length: 30 }, () => attack()), null);
        const deleted = [];
        const retention = createRetention({
            dbGet, dbRun, limitIncidents, limits: { incidents: limit, audit_log: null }, defaults: { incidents: 10, audit_log: 10 },
            onDeleted: (table, count) => deleted.push([table, count]),
        });
        await quiet(() => retention.start());
        assert.deepEqual([(await retention.state()).incidents, deleted], [left, limit ? [['incidents', 18]] : []]);

        // From now on it does not grow
        await storeIncidents(dbAll, Array.from({ length: 500 }, () => attack()), null);
        await quiet(async () => { retention.added(500); await new Promise((r) => setTimeout(r, 50)); });
        assert.equal((await retention.state()).incidents, left);
    }
});

test('failed logins cannot push other entries out of the audit log', async (t) => {
    const { dbAll, dbGet, dbRun } = await memoryDatabase(t);
    for (const action of ['user_created', ...Array(40).fill('login_failed')]) await dbRun('INSERT INTO audit_log (action) VALUES (?)', [action]);
    const retention = createRetention({ dbGet, dbRun, limitIncidents, limits: { audit_log: 20 }, onDeleted: () => {} });
    await quiet(() => retention.start());
    const actions = (await dbAll('SELECT action FROM audit_log ORDER BY id')).map((row) => row.action);
    assert.deepEqual([actions.length, actions[0]], [20, 'user_created']);
});

test('audit entries wait in order until the database works again, and the memory has a limit', async () => {
    const stored = [];
    let works = false;
    const audit = createAudit(async (sql, params) => {
        if (!works) throw new Error('locked');
        stored.push(params);
    }, { retrySeconds: 0.02 });
    await quiet(async () => {
        for (let n = 0; n < 1005; n += 1) audit.add(`action ${n}`, 'root', null, '127.0.0.1');
        await new Promise((resolve) => setTimeout(resolve, 60));
    });
    assert.deepEqual([stored.length, audit.waiting(), audit.lost()], [0, 1000, 5]);
    works = true;
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.deepEqual([stored.length, audit.waiting(), stored[0][1], stored.at(-1)[1]], [1000, 0, 'action 0', 'action 999']);
});

describe('the state of the system', () => {
    let server;
    before(async () => { server = await startServer(); });
    after(() => server.stop());

    test('the health check needs no login and tells nothing about the network', async () => {
        const { status, json } = await server.request('GET', '/api/health');
        assert.deepEqual([status, json], [200, { status: 'ok' }]);
        const locked = await server.withLockedDatabase(() => server.request('GET', '/api/health'));
        assert.deepEqual([locked.status, locked.json], [503, { status: 'database not available' }]);
    });

    test('details of the system need a login', async () => {
        assert.equal((await server.request('GET', '/api/system')).status, 401);
        const health = {
            port_timing: { total: 4, pending: 0, ready: 1, late: 0, missing: 0, invalid: 0, unmeasured: 3,
                last: { sequence: 4, switch: '1', flow_xid: 7, port_xid: 8, requested: 12, port_sent_ms: 0.1,
                    flow_ms: 1, port_ms: 1.823, cutoff_ms: 3, outcome: 'ready' } },
            uptime: 12, memory_mb: 80.5, packets_per_second: 3.5, queue: { waiting: 4, lost: 2, refused: 0, on_disk: true },
            blocks: { installed: 2, dropping: 1 }, rules: 40, max_rules: 10000, ipv6: 'forward', policy: 'lab.json', problems: ['Switch 3 does not support TCP flags'],
        };
        assert.equal((await server.report({ events: [attack({ block: 'dropping', dropped_packets: 5 })], controller: { ...CONTROLLER, ...health } })).status, 200);
        const { json } = await server.request('GET', '/api/system', { token: await server.tokenFor(ADMIN) });
        assert.deepEqual(json.detection.health, { oldest_measurement: 0.8, ...health });
        const port_timing = { ...health.port_timing, ready: 0, stale: 1,
            last: { ...health.port_timing.last, outcome: 'stale', paired_ms: 1.9, cutoff_ms: 81 } };
        assert.equal((await server.report({ controller: { ...CONTROLLER, port_timing } })).status, 200);
        const updated = await server.request('GET', '/api/system', { token: await server.tokenFor(ADMIN) });
        assert.deepEqual(updated.json.detection.health.port_timing, port_timing);
        const invalid = { ...port_timing, last: { ...port_timing.last, paired_ms: -1 } };
        await server.report({ controller: { ...CONTROLLER, port_timing: invalid } });
        const rejected = await server.request('GET', '/api/system', { token: await server.tokenFor(ADMIN) });
        assert.equal(rejected.json.detection.health.port_timing, undefined);
        assert.match(rejected.json.detection.health.problems[0], /port_timing/);
        assert.deepEqual([json.detection.state, json.detection.active_blocks, json.archive.incidents, json.archive.max_incidents], ['live', 1, 1, 100000]);
        assert.equal(json.archive.waiting_audit_entries, 0);
    });

    test('a controller cannot send anything it likes as its state, but its incidents are stored all the same', async () => {
        const token = await server.tokenFor(ADMIN);
        const health = async () => (await server.request('GET', '/api/system', { token })).json.detection.health;
        for (const change of [{ policy: 'a\u011f-politikas\u0131.json' }, { problems: Array(11).fill('x') }, { problems: ['x'.repeat(201)] }, { queue: { waiting: 1 } },
            { queue: { waiting: 1, lost: 0, refused: 0, on_disk: 'yes' } }, { ipv6: 'maybe' }, { blocks: 3 }, { memory_mb: -1 },
            { port_timing: { ready: -1 } }]) {
            const event = attack();
            const [name] = Object.keys(change);
            assert.equal((await server.report({ events: [event], controller: { ...CONTROLLER, ...change } })).status, 200, JSON.stringify(change));
            assert.equal((await server.request('GET', '/api/incidents', { token })).json[0].event_id, event.event_id);
            const shown = await health();
            assert.deepEqual(shown.problems, [`The controller sends values that are not valid: ${name}`]);
            assert.ok(name === 'problems' || !(name in shown));
        }
        for (const change of [{ switches: 'many' }, { mitigation: 'off' }, { ai_works: undefined }]) {
            assert.equal((await server.report({ controller: { ...CONTROLLER, ...change } })).status, 400, JSON.stringify(change));
        }
        assert.equal((await server.report({ controller: CONTROLLER })).status, 200, 'an older controller does not send the other values');
        assert.equal((await health()).problems, undefined);
    });
});

test('limits that make no sense stop the start', async () => {
    for (const value of ['0', '-5', 'many', '999']) {
        await assert.rejects(startServer({ INCIDENT_LIMIT: value }), /INCIDENT_LIMIT must be a whole number/);
    }
});
