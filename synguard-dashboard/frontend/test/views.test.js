// Renders the real components to text and checks what an operator reads.
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const vite = await createServer({ appType: 'custom', logLevel: 'error', server: { middlewareMode: true, hmr: false, ws: false } });
after(() => vite.close());
const load = async (path) => (await vite.ssrLoadModule(path)).default;
const Gauge = await load('/src/components/dashboard/AttackGaugeWidget.jsx');
const Map = await load('/src/components/dashboard/TopologyMap.jsx');
const Health = await load('/src/components/dashboard/SystemHealth.jsx');
const text = (component, props) => renderToStaticMarkup(createElement(component, props)).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');

const live = { state: 'live', switches: 7, mitigation: 'block', active_blocks: 0 };
const attack = {
  event_id: 'a', kind: 'flood', reason: 'Model', probability: 0.97, attacker_ip: '10.0.0.1', attacker_mac: '00:00:00:00:00:06',
  target_ip: '10.0.0.2', decision_time: '5.1 ms', block: 'installed', stored: true,
};
const gauge = (props) => text(Gauge, { attacks: [], connected: true, status: live, ...props });

test('"NO ATTACK" is shown only while the detection works and nothing is blocked', () => {
  assert.match(gauge(), /NO ATTACK/);
  assert.match(gauge({ status: { ...live, active_blocks: 1 } }), /ATTACK BLOCKED/);
  for (const props of [{ connected: false }, { status: null }, ...['no-data', 'no-switches', 'delayed', 'no-ai'].map((state) => ({ status: { ...live, state } }))]) {
    assert.match(gauge(props), /UNKNOWN/);
    assert.doesNotMatch(gauge(props), /NO ATTACK/);
  }
});

test('an attack that is not blocked or not stored is clearly marked', () => {
  assert.match(gauge({ attacks: [attack] }), /97% .*ATTACK DETECTED.*Confirmed by the switches.*10\.0\.0\.1.*00:06.*10\.0\.0\.2/);
  assert.match(gauge({ attacks: [{ ...attack, block: 'failed' }] }), /NOT blocked/);
  assert.match(gauge({ attacks: [{ ...attack, stored: false }] }), /Not stored in the archive yet/);
  assert.doesNotMatch(gauge({ attacks: [attack] }), /Not stored/);
});

test('a rule that is only installed looks different from one that drops packets', () => {
  assert.match(gauge({ attacks: [{ ...attack, block: 'dropping', dropped_packets: 2345678 }] }), /Dropping packets now 2\.3M packets dropped/);
  assert.doesNotMatch(gauge({ attacks: [attack] }), /Dropping|dropped/);
  assert.match(gauge({ attacks: [{ ...attack, dropped_packets: 0 }] }), /Confirmed by the switches 0 packets dropped/);
  assert.match(gauge({ attacks: [{ ...attack, block: 'missing' }] }), /Rule is gone from the switch/);
});

test('the health of the controller shows what is wrong, and never old values', () => {
  const health = {
    oldest_measurement: 1, uptime: 7300, memory_mb: 81.2, packets_per_second: 3.4, queue: { waiting: 3, lost: 2, refused: 0, on_disk: false },
    blocks: { installed: 4, dropping: 1 }, rules: 9000, max_rules: 10000, ipv6: 'forward', policy: null, problems: ['Switch 3 does not support TCP flags'],
  };
  const page = (props) => text(Health, { connected: true, status: { ...live, health }, ...props });
  assert.match(page(), /Waiting incidents 3, only in the memory .*Lost incidents 2 .*4, 1 of them dropping.*9000 of 10000.*IPv6 Forwarded, but not examined.*Network policy None/);
  assert.match(page(), /running for 2 h, 81 MB, 3 packets\/s.*Problem Switch 3 does not support TCP flags/);
  assert.match(page({ status: { ...live, health: { oldest_measurement: 1 } } }), /does not report anything/, 'an older controller');
  for (const props of [{ connected: false }, { status: null }, { status: { ...live, health: null } }]) {
    assert.match(page(props), /does not report anything/);
    assert.doesNotMatch(page(props), /Lost/);
  }
});

test('a deferred model alarm shows the probability and the delayed action', () => {
  const deferred = { ...attack, event_id: 'deferred', counter_deferred: true, reason: 'Counter mismatch', block: 'none' };
  const page = gauge({ attacks: [deferred] });
  assert.match(page, /97% Model probability.*MODEL ALERT.*Block Deferred for this sample.*Counter mismatch/);
  assert.doesNotMatch(page, /RULE|No model decision|ATTACK BLOCKED/);
  assert.match(gauge({ attacks: [attack, deferred] }), /ATTACK DETECTED.*1 more at the same time.*Deferred for this sample/);
});

test('a decision of a fixed limit does not show the probability of the model', () => {
  const page = gauge({ attacks: [{ ...attack, probability: 0.056, reason: 'Above the fixed limit of 50000 packets/s' }] });
  assert.match(page, /RULE No model decision/);
  assert.doesNotMatch(page, /6%/);
});

test('the selected destination and port do not imply an IP or a known sender', () => {
  const selected = { ...attack, kind: 'port', target_scope: 'destination_mac', target_mac: '00:00:00:00:00:03',
    switches: '3', ingress_port: 2, attacker_ip: null, attacker_mac: null, target_ip: null };
  assert.match(gauge({ attacks: [selected] }), /Sender Unknown.*Rule MAC 00:00:00:00:00:03 · Switch 3, port 2/);
  assert.match(gauge({ attacks: [{ ...selected, kind: 'overload', target_scope: 'switch_capacity', target_mac: null }] }),
    /Switch capacity · Switch 3, port 2/);
});

test('a card policy alert does not identify the owner as an attacker', () => {
  const card = { ...attack, kind: 'forged', card_policy: true, reason: 'Policy rule', attacker_ip: null, target_ip: null, probability: null };
  const shown = gauge({ attacks: [card] });
  assert.match(shown, /CARD POLICY VIOLATION.*Sender Unknown.*00:06/);
  assert.doesNotMatch(shown, /ATTACK DETECTED|Forged IP/);
  const map = renderToStaticMarkup(createElement(Map, { attacks: [card], trafficData: [] }));
  assert.doesNotMatch(map, /text-red-400 font-bold">10\.0\.0\.6/);
});

test('a card policy block alone never becomes an attack after the alert fades', () => {
  const status = { ...live, active_blocks: 1, active_card_blocks: 1 };
  assert.match(gauge({ status }), /CARD POLICY ENFORCED/);
  assert.doesNotMatch(gauge({ status }), /ATTACK BLOCKED/);
  assert.match(gauge({ status: { ...status, active_blocks: 2 } }), /ATTACK BLOCKED/);
  assert.doesNotMatch(gauge({ status, connected: false }), /CARD POLICY ENFORCED/);
});

test('a card policy alert and a simultaneous attack are both visible in either order', () => {
  const card = { ...attack, event_id: 'card', kind: 'forged', card_policy: true, reason: 'Policy rule', attacker_ip: null, target_ip: null };
  for (const attacks of [[card, attack], [attack, card]]) {
    const page = gauge({ attacks });
    assert.match(page, /ATTACK DETECTED/);
    assert.match(page, /Card policy violation/);
    assert.match(page, /10\.0\.0\.1/);
  }
});

test('all attacks are listed, and the map marks the network cards that send them', () => {
  const second = { ...attack, event_id: 'b', attacker_ip: '10.0.0.4', attacker_mac: '00:00:00:00:00:04', block: 'failed' };
  assert.match(gauge({ attacks: [second, attack] }), /1 more at the same time.*10\.0\.0\.1.*Confirmed/);
  const marked = renderToStaticMarkup(createElement(Map, { attacks: [second, attack], trafficData: [] }))
    .match(/text-red-400 font-bold">10\.0\.0\.\d/g).map((match) => match.at(-1));
  assert.deepEqual(marked, ['4', '6'], 'h6 uses the IP address of h1');
});
