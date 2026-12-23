// Calculations behind the live views, without React, so that they can be tested alone.

const CHART_SECONDS = 120;
const GAP_SECONDS = 5; // A pause longer than this is drawn as a gap, not as a line

// Adds one measurement to the chart. One point is the traffic of the whole network in one second.
// Every switch on the path reports the same flow, so only its highest value counts. A flow is measured
// about once per second, but not exactly, so its last value also counts in the following second.
// time: when the measurement arrived here. The clock of the server may be different.
export function addToChart(points, { src_ip, dst_ip, packets_per_second }, now) {
  const time = Math.floor(now / 1000) * 1000;
  const last = points.at(-1);
  if (last && time < last.time) return time < last.time - 5000 ? addToChart([], { src_ip, dst_ip, packets_per_second }, now) : points; // The clock was set back

  const flow = `${src_ip} -> ${dst_ip}`;
  const flows = last?.time === time ? { ...last.flows } : {};
  if (last && last.time === time - 1000) {
    for (const [name, { rate, seen }] of Object.entries(last.flows)) if (seen === last.time) flows[name] = { rate, seen };
  }
  const known = flows[flow]?.seen === time ? flows[flow].rate : 0;
  flows[flow] = { rate: Math.max(known, packets_per_second), seen: time };
  const point = { time, flows, total: Object.values(flows).reduce((sum, { rate }) => sum + rate, 0) };

  if (last?.time === time) return [...points.slice(0, -1), point];
  const gap = last && time - last.time > GAP_SECONDS * 1000 ? [{ time: last.time + 1000, flows: {}, total: null }] : [];
  return [...points, ...gap, point].filter((p) => p.time > time - CHART_SECONDS * 1000);
}

// The fastest flows of one second, for the tooltip
export const topFlows = ({ flows }, count = 3) =>
  Object.entries(flows).map(([flow, { rate }]) => [flow, rate]).sort(([, a], [, b]) => b - a).slice(0, count);

const LOG_LINES = 500; // A page that stays open for days must not fill the memory of the browser

// Adds lines to the detection log. If it gets too long, measurements go first: in a busy network
// the few lines about an attack would be gone within seconds.
export function addLines(lines, added) {
  const all = [...lines, ...added];
  let tooMany = all.length - LOG_LINES;
  if (tooMany <= 0) return all;
  const kept = all.filter((line) => line.important || (tooMany -= 1) < 0);
  return kept.slice(-LOG_LINES);
}

const PAGE = 100; // Rows per answer of GET /api/incidents

// Adds a page of incidents to those already shown. Rows that changed are replaced.
// before: the row it was requested for, if it is an older page
export function addPage({ rows, hasOlder }, page, before) {
  if (before && rows.at(-1)?.id !== before) return { rows, hasOlder }; // The list has started again since
  // More than one page of new incidents: starting again is better than a hidden gap
  if (rows.length > 0 && page.length > 0 && newestFirst(page.at(-1), rows[0]) < 0) return { rows: page, hasOlder: true };
  const byId = new Map([...rows, ...page].map((row) => [row.id, row]));
  const merged = [...byId.values()].sort(newestFirst);
  if (page.length < PAGE) return { rows: merged, hasOlder: false }; // It reaches down to the first incident
  return { rows: merged, hasOlder: hasOlder || merged.at(-1).id === page.at(-1).id };
}

// The same order as on the server
function newestFirst(a, b) {
  if (a.timestamp !== b.timestamp) return a.timestamp < b.timestamp ? 1 : -1;
  return b.id - a.id;
}

// What the state of the detection means. "level" selects the colour. Only "live" is good news:
// without measurements nobody knows whether the network is under attack.
export function describeStatus(connected, status) {
  if (!connected) return { level: 'bad', text: 'Not connected to the server' };
  switch (status?.state) {
    case 'live': return status.mitigation === 'monitor'
      ? { level: 'warning', text: 'Monitor only, nothing is blocked' }
      : { level: 'good', text: `Detection running, ${status.switches} switches` };
    case 'no-ai': return { level: 'warning', text: 'AI service not available, only fixed limits' };
    case 'delayed': return { level: 'warning', text: 'Measurements are delayed' };
    case 'no-switches': return { level: 'bad', text: 'No switch is connected' };
    case 'no-data': return { level: 'bad', text: 'No reports from the controller' };
    default: return { level: 'bad', text: 'Waiting for the state of the detection' };
  }
}

// Whether "no alert" really means "no attack". Without the AI only the very largest floods are found.
export const canSeeAttacks = (connected, status) => connected && status?.state === 'live';

const BLOCKS = {
  installed: { good: true, text: 'Confirmed by the switches' },
  pending: { good: false, text: 'Waiting for the switches' },
  failed: { good: false, text: 'NOT blocked' },
  monitor: { good: false, text: 'Monitor only, not blocked' },
  limited: { good: false, text: 'Limited, the rest is dropped' },
  none: { good: false, text: 'Not blocked' },
};
export const describeBlock = (block) => BLOCKS[block] ?? { good: false, text: 'Not recorded' };

// The probability is the reason of a decision only if the model has decided. Fixed limits and rules of
// the controller overrule it in both directions.
export const decidedByModel = (attack) => attack?.reason === 'Model' && typeof attack.probability === 'number';

// Who sends the attack, as far as it is known. The sender chooses both addresses. For forged ones
// they only tell who was impersonated, so nobody must be named as the attacker.
export function describeSender({ kind, attacker_ip, attacker_mac }) {
  if (kind === 'forged') return { name: 'Unknown', detail: `Uses the network card address ${attacker_mac}` };
  if (kind === 'new_hosts') return { name: 'Unknown', detail: 'Uses many network card addresses' };
  if (kind === 'overload') return { name: 'Unknown', detail: 'Keeps the controller busy' };
  return { name: attacker_ip ?? attacker_mac, detail: attacker_ip ? attacker_mac : '' };
}

// Mininet numbers the network cards like the hosts, so h4 has 00:00:00:00:00:04. The card tells more
// than the IP address, because floods often use the IP address of another host.
export const sendsAttack = (attacks, hostNumber) => attacks.some(({ kind, attacker_mac }) =>
  !['forged', 'new_hosts'].includes(kind) && attacker_mac === `00:00:00:00:00:0${hostNumber}`);
