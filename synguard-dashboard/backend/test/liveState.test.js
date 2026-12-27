const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createLiveState } = require('../liveState');
const { checkReport } = require('../validation');
const { CONTROLLER, attack } = require('./helpers');

// A live state with a clock that is moved by hand. Every second it hears from the controller.
function setup() {
    let time = 5_000_000;
    const sent = [];
    const live = createLiveState((name, data) => sent.push([name, data]), () => time);
    return {
        live, sent,
        wait: (seconds, events = () => [], controller = CONTROLLER) => {
            for (let i = 0; i < seconds; i += 1) {
                time += 1000;
                if (controller) live.update(controller, events(), true);
                live.tick();
            }
        },
        shown: () => live.attacks().map((a) => [a.attacker_ip, a.block]),
    };
}

test('an attack that is not blocked stays visible as long as it goes on', () => {
    const { live, wait, shown } = setup();
    const event = attack({ block: 'failed', seen_ago: 0 });
    wait(50, () => [event]);
    assert.deepEqual(shown(), [['10.0.0.4', 'failed']]);
    wait(9);
    assert.equal(shown().length, 1, 'and for a moment longer');
    wait(3);
    assert.deepEqual([shown(), live.status().active_blocks], [[], 0]);
});

test('whoever turns out to be a victim is not shown as an attacker any more', () => {
    const { live, shown } = setup();
    const event = attack({ block: 'installed', seen_ago: 0 });
    live.update(CONTROLLER, [event], true);
    assert.deepEqual([shown(), live.status().active_blocks], [[['10.0.0.4', 'installed']], 1]);
    live.update(CONTROLLER, [{ ...event, kind: 'reply', block: 'expired', revision: 2 }], true);
    assert.deepEqual([shown(), live.status().active_blocks], [[], 0]);
});

test('late updates cannot restore a retracted attack, even when storage is unavailable', () => {
    const { live, shown, wait } = setup();
    const first = attack({ revision: 1, block: 'installed' });
    const correction = { ...first, revision: 2, kind: 'reply', block: 'expired' };
    live.update(CONTROLLER, [first], true);
    live.update(CONTROLLER, [correction], false);
    wait(12);
    live.update(CONTROLLER, [first, { ...first, revision: undefined }], false);
    assert.deepEqual([shown(), live.status().active_blocks], [[], 0]);
    const newer = { ...first, revision: 3 };
    live.update(CONTROLLER, [newer, correction], false);
    assert.equal(live.attacks()[0].stored, false);
    live.update(CONTROLLER, [newer], true);
    assert.equal(live.attacks()[0].stored, true);
    assert.equal(live.status().active_blocks, 1);
});

test('a failed retry cannot undo storage confirmation for the same numbered revision', () => {
    const { live } = setup();
    const event = attack({ revision: 3 });
    live.update(CONTROLLER, [event], true);
    live.update(CONTROLLER, [event], false);
    assert.equal(live.attacks()[0].stored, true);
    live.update(CONTROLLER, [{ ...event, revision: 4, block: 'installed' }], false);
    assert.equal(live.attacks()[0].stored, false);

    const legacy = attack();
    live.update(CONTROLLER, [legacy], true);
    live.update(CONTROLLER, [{ ...legacy, block: 'installed' }], false);
    assert.equal(live.attacks().find((a) => a.event_id === legacy.event_id).stored, false);
});

test('a deferred model alarm stays visible without counting as a block', () => {
    const { live } = setup();
    const event = attack({ reason: 'Counter mismatch', counter_deferred: true, block: 'none' });
    const validate = changes => checkReport({ controller: CONTROLLER, measurements: [], events: [{ ...event, ...changes }] });
    assert.equal(validate({}), null);
    live.update(CONTROLLER, [event], true);
    assert.equal(live.attacks()[0].counter_deferred, true);
    assert.equal(live.attacks()[0].probability, event.probability);
    assert.equal(live.status().active_blocks, 0);
    for (const invalid of [{ counter_deferred: 'true' }, { block: 'installed' }, { kind: 'reply' }, { probability: null }]) {
        assert.match(validate(invalid), /counter_deferred/);
    }
});

test('a blocked attack makes room, but its block is counted until it ends', () => {
    const { live, wait, shown } = setup();
    live.update(CONTROLLER, [attack({ block: 'installed', seen_ago: 0 })], true);
    wait(11);
    assert.deepEqual([shown(), live.status().active_blocks], [[], 1]);
    wait(50);
    assert.equal(live.status().active_blocks, 0);
});

test('a card policy block keeps its type after the live alert fades', () => {
    const { live, wait, shown } = setup();
    const card = attack({ kind: 'forged', card_policy: true, src_ip: null, dst_ip: null, block: 'installed', seen_ago: 0 });
    const counts = () => [live.status().active_blocks, live.status().active_card_blocks ?? 0];
    live.update(CONTROLLER, [card], true);
    wait(11);
    assert.deepEqual(shown(), []);
    assert.deepEqual(counts(), [1, 1]);
    live.update(CONTROLLER, [attack({ block: 'dropping', seen_ago: 0 })], true);
    assert.deepEqual(counts(), [2, 1]);
    wait(50);
    assert.deepEqual(counts(), [1, 0]);
    wait(11);
    assert.deepEqual(counts(), [0, 0]);
});

test('all attacks are kept, and the ones that are not blocked come first', () => {
    const { live, shown } = setup();
    const at = (ip, block, age) => attack({ src_ip: ip, block, age, seen_ago: 0 });
    live.update(CONTROLLER, [at('10.0.0.4', 'failed', 9), at('10.0.0.6', 'installed', 2), at('10.0.0.7', 'installed', 1), at('10.0.0.8', 'monitor', 3)], true);
    assert.deepEqual(shown().map(([ip]) => ip), ['10.0.0.8', '10.0.0.4', '10.0.0.7', '10.0.0.6']);
});

test('an old attack that arrives late is not shown as a current one', () => {
    const { live, wait, shown } = setup();
    const late = attack({ block: 'installed', age: 3 * 3600, seen_ago: 3 * 3600 });
    wait(3, () => [late]);
    assert.deepEqual([shown(), live.status().active_blocks], [[], 0]);
});

test('silence and every problem of the detection have their own state', () => {
    const { live, wait } = setup();
    assert.equal(live.status().state, 'no-data', 'before the first report');
    const states = [{}, { ai_works: false }, { oldest_measurement: 10 }, { oldest_measurement: 11 }, { switches: 0 }].map((change) => {
        wait(1, () => [], { ...CONTROLLER, ...change });
        return live.status().state;
    });
    assert.deepEqual(states, ['live', 'no-ai', 'live', 'delayed', 'no-switches']);
    wait(1);
    wait(7, null, null);
    assert.equal(live.status().state, 'live', 'one lost report is normal');
    wait(2, null, null);
    assert.equal(live.status().state, 'no-data');
});

test('browsers are told about changes only', () => {
    const { live, sent, wait } = setup();
    const event = attack({ seen_ago: 0 });
    wait(5, () => [event]);
    live.update(CONTROLLER, [{ ...event, block: 'installed' }], true);
    live.update(CONTROLLER, [{ ...event, block: 'installed' }], false);
    assert.deepEqual(sent.filter(([name]) => name === 'attacks').map(([, list]) => list.map((a) => [a.block, a.stored])),
        [[['pending', true]], [['installed', true]], [['installed', false]]]);
    assert.equal(sent.filter(([name]) => name === 'system-status').length, 2, 'the start, and the new block');
});
