const { test, before, after, describe } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { readIncidents } = require('../incidents');
const { ADMIN, CONTROLLER, attack, measurement, secret, startServer } = require('./helpers');

const USER = { username: 'operator', password: 'operator-password-1' };
let server, adminToken, userToken;

before(async () => {
    server = await startServer();
    adminToken = await server.tokenFor(ADMIN);
    await server.request('POST', '/api/users', { token: adminToken, body: { ...USER, role: 'user' } });
    userToken = await server.tokenFor(USER);
});
after(() => server.stop());

describe('reports on /api/traffic-log', () => {
    const incidents = async (query = '', token = adminToken) => (await server.request('GET', `/api/incidents${query}`, { token })).json;

    test('a missing or wrong key is rejected, and so is an admin token', async () => {
        const events = [attack()];
        assert.equal((await server.report({ events }, {})).status, 401);
        assert.equal((await server.report({ events }, { 'X-Service-Key': secret() })).status, 401);
        assert.equal((await server.report({ events }, { Authorization: `Bearer ${adminToken}` })).status, 401);
        assert.deepEqual(await incidents(), []);
    });

    test('the key is checked before the content is read', async () => {
        const send = (headers) => fetch(`${server.url}/api/traffic-log`, {
            method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: '{broken',
        });
        assert.equal((await send({})).status, 401);
        assert.equal((await send({ 'X-Service-Key': server.serviceKey })).status, 400);
    });

    test('a report of the real controller is accepted', async () => {
        // Written by tests/test_controller.py, which fails if the controller sends something else
        const report = JSON.parse(fs.readFileSync(path.join(__dirname, '../../../tests/example-report.json')));
        assert.ok(report.measurements.length > 0 && report.events.length > 0);
        const answer = await server.report(report);
        assert.equal(answer.status, 200, answer.text);
        const stored = await incidents();
        for (const event of report.events) {
            const row = stored.find((r) => r.event_id === event.event_id);
            assert.deepEqual([row.source_ip, row.source_mac, row.target_ip, row.packets_per_second, row.block, row.switches],
                [event.src_ip, event.src_mac, event.dst_ip, event.packets_per_second, event.block, event.switches.join(', ')]);
        }
    });

    test('an attack is stored with everything needed to understand it', async () => {
        const event = attack({ switches: ['3', '12'] });
        const now = Date.now();
        assert.equal((await server.report({ events: [event] })).status, 200);
        const { id, user_id: userId_, timestamp, updated_at: updated, ...row } = (await incidents('', userToken))[0];
        assert.deepEqual(row, {
            event_id: event.event_id, attack_type: 'DDoS L4 Flood',
            severity: 'CRITICAL', source_ip: '10.0.0.4', source_mac: '00:00:00:00:00:04', target_ip: '10.0.0.2',
            detection_time: '5.1 ms', probability: 97, reason: 'Model', packets_per_second: 45000, switches: '3, 12', block: 'pending',
            dropped_packets: null, dropped_bytes: null,
        });
        assert.ok(id > 0 && userId_ === null && Math.abs(Date.parse(timestamp) - now) < 2000 && Math.abs(Date.parse(updated) - now) < 2000);
    });

    test('the same event sent again updates its row instead of adding one', async () => {
        const event = attack();
        const before = (await incidents()).length;
        for (const change of [{}, {}, { block: 'installed', switches: ['1', '2'], packets_per_second: 90000 }]) {
            assert.equal((await server.report({ events: [{ ...event, ...change }] })).status, 200);
        }
        const rows = await incidents();
        assert.equal(rows.length, before + 1);
        assert.deepEqual([rows[0].block, rows[0].switches, rows[0].packets_per_second], ['installed', '1, 2', 90000]);
    });

    test('a report that arrives late does not replace a newer one', async () => {
        const event = attack();
        const states = [];
        for (const [revision, block, packets] of [[1, 'pending', null], [4, 'dropping', 900], [2, 'installed', 0], [4, 'dropping', 900], [5, 'expired', 1234]]) {
            const res = await server.report({ events: [{ ...event, revision, block, dropped_packets: packets, dropped_bytes: packets && packets * 60 }] });
            assert.equal(res.status, 200, 'or the controller would send it for ever');
            const [row] = await incidents();
            states.push([row.block, row.dropped_packets]);
        }
        assert.deepEqual(states, [['pending', null], ['dropping', 900], ['dropping', 900], ['dropping', 900], ['expired', 1234]]);
        assert.equal((await incidents())[0].dropped_bytes, 1234 * 60);
    });

    test('a block of which nothing is heard any more is not shown as working', async () => {
        const events = ['dropping', 'installed', 'pending', 'expired', 'failed', 'limited'].map((block) => attack({ block }));
        await server.report({ events });
        const shown = async () => Object.fromEntries((await incidents()).slice(0, events.length).map((row) => [row.event_id, row.block]));
        assert.deepEqual(Object.values(await shown()).sort(), ['dropping', 'expired', 'failed', 'installed', 'limited', 'pending']);
        await server.sql(`UPDATE incidents SET updated_at = '2026-01-01T00:00:00.000Z' WHERE event_id IN (${events.map((e) => `'${e.event_id}'`).join(',')})`);
        const later = await shown();
        assert.deepEqual(events.map((e) => later[e.event_id]), ['unknown', 'unknown', 'unknown', 'expired', 'failed', 'limited']);

        const port = attack({ block: 'limited', kind: 'port' }); // This one has a rule on the switch
        await server.report({ events: [port] });
        assert.equal((await incidents())[0].block, 'limited');
        await server.sql(`UPDATE incidents SET updated_at = '2026-01-01T00:00:00.000Z' WHERE event_id = '${port.event_id}'`);
        assert.equal((await incidents())[0].block, 'unknown');
    });

    test('whoever turns out to be a victim is not shown as an attacker any more', async () => {
        const event = attack({ revision: 1 });
        for (const kind of ['flood', 'reply']) await server.report({ events: [{ ...event, kind, revision: event.revision += 1 }] });
        const [row] = await incidents();
        assert.deepEqual([row.attack_type, row.severity], ['Reply to a Flood', 'INFO']);
    });

    test('no source address is exempt, not even the one of the lab server', async () => {
        const kinds = ['flood', 'reply', 'echo', 'distributed', 'forged', 'port', 'new_hosts', 'overload'];
        // All at the same moment, so that the order of the report decides
        const events = kinds.map((kind) => attack({ kind, src_ip: '10.0.0.2', block: kind === 'overload' ? 'limited' : 'installed' }));
        assert.equal((await server.report({ events })).status, 200);
        const rows = (await incidents()).slice(0, kinds.length).reverse();
        assert.deepEqual(rows.map((r) => [r.event_id, r.source_ip]), events.map((e) => [e.event_id, '10.0.0.2']));
        assert.deepEqual(rows.map((r) => r.severity), ['CRITICAL', 'INFO', 'INFO', 'CRITICAL', 'CRITICAL', 'CRITICAL', 'CRITICAL', 'CRITICAL']);
        assert.equal(rows.at(-1).block, 'limited');
    });

    test('card policy and IP alerts keep their own types across revisions and archive reads', async () => {
        const metadata = { kind: 'forged', src_ip: null, dst_ip: null, block: 'monitor', revision: 1 };
        const card = attack({ ...metadata, card_policy: true, reason: 'Device not on the allowlist' });
        const ip = attack({ ...metadata, reason: 'New IP address after a flood from one network card on switch 1, port 2' });
        const legacy = attack({ ...metadata, reason: 'Network card 00:00:00:00:00:04 on switch 1, port 2 is not allowed there by the policy' });
        const unrelated = attack({ ...metadata, kind: 'flood', reason: legacy.reason });
        assert.equal((await server.report({ events: [card, ip, legacy, unrelated] })).status, 200);
        assert.equal((await server.report({ events: [{ ...card, revision: 2 }] })).status, 200);
        const rows = await incidents();
        for (const [event, expected] of [[card, 'Network Card Policy Violation'], [legacy, 'Network Card Policy Violation'],
            [ip, 'Forged IP Addresses'], [unrelated, 'DDoS L4 Flood']]) {
            const found = rows.filter((row) => row.event_id === event.event_id);
            assert.equal(found.length, 1);
            assert.deepEqual([found[0].attack_type, found[0].severity, found[0].reason, found[0].block],
                [expected, 'CRITICAL', event.reason, 'monitor']);
        }
        // An older dashboard persisted this title even when the card itself was not allowed.
        await server.sql(`UPDATE incidents SET attack_type = 'Forged IP Addresses' WHERE event_id = '${legacy.event_id}'`);
        assert.equal((await incidents()).find((r) => r.event_id === legacy.event_id).attack_type, 'Network Card Policy Violation');
    });

    test('legacy card policy diagnostics must match the archived source and switch exactly', async () => {
        const prefix = 'Network card 00:00:00:00:00:ab on switch 3, port 2 ';
        const old = { attack_type: 'Forged IP Addresses', source_mac: '00:00:00:00:00:AB', switches: '3' };
        const cards = ['is not the one of this port (00:00:00:00:00:02)', 'belongs to switch 4, port 3',
            'belongs to switch 4, port 3, and is still in use there'].map((why) => ({ ...old, reason: prefix + why }));
        const ambiguous = [{ ...cards[0], switches: '4' }, { ...cards[0], source_mac: null }, { ...cards[0], target_ip: '10.0.0.1' },
            { ...cards[0], source_mac: '00:00:00:00:00:04' }, { ...old, reason: prefix + 'is not the one of this port (abc)' },
            { ...old, reason: prefix + 'is not allowed there by the policy (uncertain)' }];
        const rows = [...cards, ...ambiguous].map(Object.freeze);
        const shown = await readIncidents(async () => rows, null);
        assert.deepEqual(shown.slice(0, cards.length), cards.map((row) => ({ ...row, attack_type: 'Network Card Policy Violation' })));
        assert.deepEqual(shown.slice(cards.length), ambiguous);
        assert.ok(rows.every((row) => row.attack_type === old.attack_type));
    });

    test('the card policy marker is only valid for card alerts', async () => {
        const card = { kind: 'forged', card_policy: true, src_ip: null, dst_ip: null };
        for (const event of [attack({ ...card, kind: 'flood' }), attack({ ...card, card_policy: 'true' }),
            attack({ ...card, src_mac: null }), attack({ ...card, src_ip: '10.0.0.4' })]) {
            assert.equal((await server.report({ events: [event] })).status, 400);
        }
    });

    test('incomplete or contradictory target information is rejected', async () => {
        const base = { kind: 'port', dst_ip: null, target_scope: 'destination_mac', ingress_port: 2, dst_mac: '00:00:00:00:00:03' };
        for (const change of [{ ingress_port: 0 }, { dst_mac: null }, { switches: [] }, { dst_ip: '10.0.0.3' },
            { target_scope: 'ingress_port' }, { kind: 'overload' }, { target_scope: undefined }]) {
            assert.equal((await server.report({ events: [attack({ ...base, ...change })] })).status, 400);
        }
    });

    test('normal measurements are not incidents', async () => {
        const before = (await incidents()).length;
        assert.equal((await server.report({ measurements: [measurement({ probability: 0.87 })] })).status, 200);
        assert.equal((await incidents()).length, before);
    });

    test('incidents that arrive late are sorted by their own time', async () => {
        const own = await startServer();
        try {
            const token = await own.tokenFor(ADMIN);
            const read = async (query = '') => (await own.request('GET', `/api/incidents${query}`, { token })).json;
            // After an outage the controller sends the newest first: number 51 to 150, then 1 to 50
            const events = (from, to) => Array.from({ length: to - from + 1 }, (_, i) =>
                attack({ reason: String(from + i), age: 3600 - from - i, seen_ago: 3600 - from - i }));
            for (const batch of [events(51, 150), events(1, 50)]) assert.equal((await own.report({ events: batch })).status, 200);
            const first = await read();
            const second = await read(`?before=${first.at(-1).id}`);
            assert.deepEqual([...first, ...second].map((r) => Number(r.reason)), Array.from({ length: 150 }, (_, i) => 150 - i));
            assert.ok(Math.abs(Date.parse(first[0].timestamp) - (Date.now() - 3450_000)) < 3000);
            assert.deepEqual(await read('?before=999999'), [], 'an unknown entry');
        } finally {
            await own.stop();
        }
    });

    test('a large report is accepted', async () => {
        const switches = Array.from({ length: 100 }, (_, n) => String(2n ** 64n - 1n - BigInt(n)));
        const events = Array.from({ length: 100 }, () => attack({ reason: 'x'.repeat(200), switches }));
        const measurements = Array.from({ length: 500 }, () => measurement());
        assert.ok(JSON.stringify({ events, measurements }).length > 250_000);
        assert.equal((await server.report({ events, measurements })).status, 200);
    });

    test('malformed reports are rejected even with the right key', async () => {
        const bad = [
            ...[{ src_ip: 'not-an-ip' }, { src_ip: 'fe80::1' }, { dst_ip: undefined }, { result: 'BLOCKED?' }, { switch: 1 }, { probability: 5 },
                { packets_per_second: -1 }, { packets_per_second: '5' }, { packets_per_second: null }].map((m) => ({ measurements: [measurement(m)] })),
            ...[{ event_id: 'x' }, { event_id: undefined }, { kind: 'other' }, { kind: 'constructor' }, { reason: '\u001b[31mred' }, { reason: '' }, { reason: 'x'.repeat(201) },
                { src_ip: `fe80::1%${'a'.repeat(1000)}` }, { src_mac: 'none' }, { age: -1 }, { seen_ago: undefined }, { age: '1' }, { dst_ip: 'x' }, { decision_ms: -1 }, { packets_per_second: 1e13 }, { block: null }, { switches: ['a'] },
                { switches: '1' }, { probability: '1' }].map((e) => ({ events: [attack(e)] })),
            { controller: null }, { controller: { ...CONTROLLER, switches: -1 } }, { controller: { ...CONTROLLER, ai_works: 1 } }, { controller: { ...CONTROLLER, oldest_measurement: null } }, { controller: { ...CONTROLLER, mitigation: 'off' } },
            { events: {} }, { events: [null] }, { measurements: 'none' }, { events: Array(101).fill(attack()) },
        ];
        const before = Math.max(...(await incidents()).map((r) => r.id));
        for (const body of bad) assert.equal((await server.report(body)).status, 400, JSON.stringify(body).slice(0, 200));
        assert.equal(Math.max(...(await incidents()).map((r) => r.id)), before);
        assert.ok(server.isRunning());
    });

    test('older incidents are returned in pages of 100', async () => {
        const own = await startServer();
        try {
            const rows = Array.from({ length: 130 }, (_, n) => `('2026-01-01T00:00:00.000Z', '10.0.0.${n}')`);
            await own.sql(`INSERT INTO incidents (timestamp, source_ip) VALUES ${rows.join(',')}`);
            const token = await own.tokenFor(ADMIN);
            const page = (query) => own.request('GET', `/api/incidents${query}`, { token });
            const first = (await page('')).json;
            assert.deepEqual([first.length, first[0].source_ip], [100, '10.0.0.129']);
            const second = (await page(`?before=${first[99].id}`)).json;
            assert.deepEqual([second.length, second[0].source_ip, second[29].source_ip], [30, '10.0.0.29', '10.0.0.0']);
            assert.equal((await page('?before=x')).status, 400);
        } finally {
            await own.stop();
        }
    });
});

describe('an incident that cannot be stored', () => {
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

    test('is never confirmed, and is stored when it is sent again', async () => {
        const own = await startServer();
        try {
            // Five reports at the same time, and a lock that outlasts the second SQLite waits for it
            const reports = Array.from({ length: 5 }, () => [attack(), attack()]);
            const token = await own.tokenFor(ADMIN); // the audit entry has to be written before the lock
            await sleep(200);
            let pending;
            await own.withLockedDatabase(async () => {
                pending = Promise.all(reports.map((events) => own.report({ events })));
                await sleep(1500);
            }, 'IMMEDIATE');
            const answers = await pending;
            const stored = async () => new Set((await own.request('GET', '/api/incidents', { token })).json.map((r) => r.event_id));
            const inArchive = await stored();
            assert.ok(answers.some((a) => a.status === 503), 'the lock was long enough');
            answers.forEach((answer, i) => {
                if (answer.status === 200) assert.ok(reports[i].every((e) => inArchive.has(e.event_id)), 'confirmed but missing');
            });
            assert.match(own.log(), /Incident could not be stored: SQLITE_BUSY/);

            for (const events of reports) assert.equal((await own.report({ events })).status, 200);
            assert.equal((await stored()).size, 10);
        } finally {
            await own.stop();
        }
    });

    test('many logins at the same time do not hold up the storage', async () => {
        const own = await startServer();
        try {
            await own.tokenFor(ADMIN);
            const logins = Promise.all(Array.from({ length: 40 }, () => own.login(ADMIN)));
            await sleep(50);
            const start = performance.now();
            assert.equal((await own.report({ events: Array.from({ length: 100 }, () => attack()) })).status, 200);
            const reported = performance.now() - start;
            await logins;
            assert.ok(reported < (performance.now() - start) / 2, `report ${reported} ms, logins ${performance.now() - start} ms`);
        } finally {
            await own.stop();
        }
    });

    test('does not stop the server, whatever the reason', async () => {
        const own = await startServer();
        try {
            await own.sql('ALTER TABLE incidents RENAME TO moved');
            for (let i = 0; i < 3; i += 1) assert.equal((await own.report({ events: [attack()] })).status, 503);
            assert.ok(own.isRunning());
            await own.sql('ALTER TABLE moved RENAME TO incidents');
            assert.equal((await own.report({ events: [attack()] })).status, 200);
        } finally {
            await own.stop();
        }
    });
});
