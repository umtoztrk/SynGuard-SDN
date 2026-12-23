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

test('a decision of a fixed limit does not show the probability of the model', () => {
  const page = gauge({ attacks: [{ ...attack, probability: 0.056, reason: 'Above the fixed limit of 50000 packets/s' }] });
  assert.match(page, /RULE No model decision/);
  assert.doesNotMatch(page, /6%/);
});

test('all attacks are listed, and the map marks the network cards that send them', () => {
  const second = { ...attack, event_id: 'b', attacker_ip: '10.0.0.4', attacker_mac: '00:00:00:00:00:04', block: 'failed' };
  assert.match(gauge({ attacks: [second, attack] }), /1 more at the same time.*10\.0\.0\.1.*Confirmed/);
  const marked = renderToStaticMarkup(createElement(Map, { attacks: [second, attack], trafficData: [] }))
    .match(/text-red-400 font-bold">10\.0\.0\.\d/g).map((match) => match.at(-1));
  assert.deepEqual(marked, ['4', '6'], 'h6 uses the IP address of h1');
});
