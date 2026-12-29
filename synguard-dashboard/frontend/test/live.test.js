import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  addLines, addPage, addToChart, canSeeAttacks, decidedByModel, describeBlock, describeDropped, describeHealth, describeSender, describeStatus,
  sendsAttack, severityStyle, topFlows,
} from '../src/live.js';

// One measurement that arrives in the given second
const m = (second, rate, change = {}) => [{ src_ip: '10.0.0.4', dst_ip: '10.0.0.2', packets_per_second: rate, ...change }, second * 1000 + 300];
const chart = (...measurements) => measurements.reduce((points, [data, now]) => addToChart(points, data, now), []);
const totals = (points) => points.map((p) => [p.time / 1000, p.total]);

test('a flow that crosses several switches is counted once', () => {
  assert.deepEqual(totals(chart(m(1, 900), m(1, 1000), m(1, 950), m(1, 10, { src_ip: '10.0.0.1' }))), [[1, 1010]]);
});

test('a measurement that comes a little late does not look like a dip', () => {
  const other = { src_ip: '10.0.0.1' };
  // The second flow is not measured in second 2, and stops after second 3
  assert.deepEqual(totals(chart(m(1, 100), m(1, 10, other), m(2, 100), m(3, 100), m(3, 20, other), m(4, 100), m(5, 100))),
    [[1, 110], [2, 110], [3, 120], [4, 120], [5, 100]]);
  assert.deepEqual(totals(chart(m(1, 100), m(2, 5))), [[1, 100], [2, 5]], 'a lower value replaces the old one');
});

test('silence is a gap in the chart, a slow measurement is not', () => {
  assert.deepEqual(totals(chart(m(1, 7), m(6, 7), m(20, 7))), [[1, 7], [6, 7], [7, null], [20, 7]]);
});

test('the chart keeps two minutes and survives a clock that is set back', () => {
  const points = chart(...Array.from({ length: 300 }, (_, n) => m(n, 1)));
  assert.equal(points.length, 120);
  assert.equal(addToChart(points, ...m(297, 1)), points);
  assert.deepEqual(totals(addToChart(points, ...m(5, 1))), [[5, 1]]);
});

test('the tooltip names the fastest flows', () => {
  const [point] = chart(m(1, 5), m(1, 50, { src_ip: '10.0.0.6' }), m(1, 20, { src_ip: '10.0.0.7' }));
  assert.deepEqual(topFlows(point, 2), [['10.0.0.6 -> 10.0.0.2', 50], ['10.0.0.7 -> 10.0.0.2', 20]]);
});

test('pages of incidents are put together without gaps, doubles or old states', () => {
  const rows = (from, to) => Array.from({ length: from - to + 1 }, (_, n) => ({ id: from - n }));
  const range = ({ rows: list, hasOlder }) => [list[0]?.id, list.at(-1)?.id, list.length, hasOlder];
  const start = { rows: [], hasOlder: false };
  assert.deepEqual(range(addPage(start, [])), [undefined, undefined, 0, false]);
  assert.deepEqual(range(addPage(start, rows(30, 1))), [30, 1, 30, false]);
  const first = addPage(start, rows(230, 131));
  assert.deepEqual(range(first), [230, 131, 100, true]);
  const second = addPage(first, rows(130, 31));
  assert.deepEqual(range(second), [230, 31, 200, true]);
  const all = addPage(second, rows(30, 1));
  assert.deepEqual(range(all), [230, 1, 230, false]);
  assert.deepEqual(range(addPage(all, rows(235, 136))), [235, 1, 235, false], 'a refresh keeps the older rows');
  assert.deepEqual(range(addPage(all, rows(900, 801))), [900, 801, 100, true], 'too many new ones in between');
  assert.deepEqual(range(addPage(all, rows(30, 1), 31)), [230, 1, 230, false], 'an older page for a list that has changed is ignored');
  assert.deepEqual(range(addPage(first, rows(130, 31), 131)), [230, 31, 200, true]);
  const changed = addPage({ rows: [{ id: 1, block: 'pending' }], hasOlder: false }, [{ id: 1, block: 'installed' }]);
  assert.deepEqual(changed.rows, [{ id: 1, block: 'installed' }]);
});

test('only a running detection looks good', () => {
  const good = ['live', 'no-ai', 'delayed', 'no-switches', 'no-data', undefined, 'something new']
    .filter((state) => describeStatus(true, { state, switches: 7, mitigation: 'block' }).level === 'good');
  assert.deepEqual(good, ['live']);
  assert.equal(describeStatus(false, { state: 'live' }).level, 'bad');
  assert.equal(describeStatus(true, { state: 'live', mitigation: 'monitor' }).level, 'warning');
  const states = ['live', 'no-ai', 'delayed', 'no-switches', 'no-data', undefined];
  assert.deepEqual(states.filter((state) => canSeeAttacks(true, { state })), ['live']);
  assert.deepEqual([canSeeAttacks(false, { state: 'live' }), canSeeAttacks(true, null)], [false, false]);
});

test('a block counts as good only when the switches have confirmed it', () => {
  const states = ['installed', 'dropping', 'expired', 'pending', 'failed', 'missing', 'unknown', 'monitor', 'limited', 'none', null, 'something new'];
  assert.deepEqual(states.filter((block) => describeBlock(block).good), ['installed', 'dropping', 'expired']);
  assert.equal(new Set(states.map((block) => describeBlock(block).text)).size, 11, 'only the last two look the same');
  assert.deepEqual([describeDropped(0), describeDropped(577776), describeDropped(null), describeDropped()], ['0 packets dropped', '577.8K packets dropped', null, null]);
});

test('problems of the controller are visible', () => {
  const healthy = {
    queue: { waiting: 0, lost: 0, refused: 0, on_disk: true }, blocks: { installed: 2, dropping: 1 }, rules: 100, max_rules: 1000,
    ipv6: 'drop', policy: 'start-topology.json', uptime: 5000, memory_mb: 86.4, packets_per_second: 3, problems: [],
  };
  const levels = (change) => describeHealth({ ...healthy, ...change }).filter((row) => row.level !== 'good').map((row) => [row.name, row.level]);
  assert.deepEqual(levels({}), []);
  assert.deepEqual(levels({ queue: { waiting: 1, lost: 0, refused: 0, on_disk: false } }), [['Waiting incidents', 'warning']]);
  assert.deepEqual(levels({ queue: { waiting: 0, lost: 1, refused: 2, on_disk: true } }), [['Lost incidents', 'bad']]);
  assert.deepEqual(levels({ rules: 800 }), [['Rules on the fullest switch', 'warning']]);
  assert.deepEqual(levels({ ipv6: 'forward', policy: null }), [['IPv6', 'warning'], ['Network policy', 'warning']]);
  assert.deepEqual(levels({ problems: ['Switch 1 does not support meters'] }), [['Problem', 'bad']]);
  assert.deepEqual([describeHealth(null), describeHealth({})], [[], []], 'nothing is invented for an older controller');
});

test('lines about attacks stay longer in the log than measurements', () => {
  const lines = (count, change) => Array.from({ length: count }, (_, n) => ({ id: n, ...change }));
  let log = addLines(lines(100), lines(3, { important: true }));
  for (let i = 0; i < 20; i += 1) log = addLines(log, lines(140));
  assert.deepEqual([log.length, log.filter((l) => l.important).length], [500, 3]);
  assert.equal(addLines([], lines(700, { important: true })).length, 500);
  assert.deepEqual(addLines(lines(499), [{ id: 'new' }, { id: 'newer' }]).slice(-2).map((l) => l.id), ['new', 'newer']);
});

test('the owner of a forged address is not named as the attacker', () => {
  const flood = { kind: 'flood', attacker_ip: '10.0.0.1', attacker_mac: '00:00:00:00:00:06' };
  const forged = { kind: 'forged', attacker_ip: null, attacker_mac: '00:00:00:00:00:02' };
  const second = { kind: 'distributed', attacker_ip: '10.0.0.4', attacker_mac: '00:00:00:00:00:04' };
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 8].filter((n) => sendsAttack([flood, forged, second], n)), [4, 6]);
  assert.deepEqual([flood, forged, second, { kind: 'new_hosts' }].map((a) => describeSender(a).name), ['10.0.0.1', 'Unknown', '10.0.0.4', 'Unknown']);
});

test('late incidents are sorted into the list by their time', () => {
  const row = (id, time) => ({ id, timestamp: `2026-12-23T10:00:${String(time).padStart(2, '0')}.000Z` });
  const shown = { rows: [row(1, 50), row(2, 40)], hasOlder: false };
  assert.deepEqual(addPage(shown, [row(1, 50), row(3, 45), row(2, 40)]).rows.map((r) => r.id), [1, 3, 2]);
});

test('the model is named only for its own decisions', () => {
  const cases = [['Model', 0.97], ['Model', 0.4], ['Above the fixed limit of 50000 packets/s', 0.7], ['Causes 20000 small answers/s', 0.9], ['Model', null]];
  assert.deepEqual(cases.map(([reason, probability]) => decidedByModel({ reason, probability })), [true, true, false, false, false]);
  assert.equal(decidedByModel(undefined), false);
  assert.equal(describeSender({ kind: 'overload', attacker_ip: null, attacker_mac: null }).name, 'Unknown');
});

test('a warning looks neither like an attack nor like an observation', () => {
  const looks = ['CRITICAL', 'WARNING', 'INFO'].map((severity) => severityStyle(severity));
  for (const part of ['badge', 'text']) assert.equal(new Set(looks.map((look) => look[part])).size, 3);
  assert.deepEqual(severityStyle('something new'), looks[0], 'what is unknown must not look harmless');
});
