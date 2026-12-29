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

// "installed" only means that the rule is there. "dropping" is the proof that it stops something.
const BLOCKS = {
  dropping: { good: true, text: 'Dropping packets now' },
  installed: { good: true, text: 'Confirmed by the switches' },
  expired: { good: true, text: 'Block has ended' },
  pending: { good: false, text: 'Waiting for the switches' },
  failed: { good: false, text: 'NOT blocked' },
  missing: { good: false, text: 'Rule is gone from the switch' },
  unknown: { good: false, text: 'No final report' },
  monitor: { good: false, text: 'Monitor only, not blocked' },
  limited: { good: false, text: 'Limited, the rest is dropped' },
  none: { good: false, text: 'Not blocked' },
};
export const describeBlock = (block) => BLOCKS[block] ?? { good: false, text: 'Not recorded' };

// A warning must not look like an attack, and not like something that nobody has to read
const SEVERITIES = {
  INFO: { badge: 'bg-zinc-500/10 text-zinc-400 border-zinc-500/20', text: 'text-zinc-300' },
  WARNING: { badge: 'bg-amber-500/10 text-amber-400 border-amber-500/20', text: 'text-amber-400' },
};
export const severityStyle = (severity) => SEVERITIES[severity] ?? { badge: 'bg-red-500/10 text-red-500 border-red-500/20', text: 'text-red-400' };

const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });
// Nothing is shown for incidents without a rule that counts, and for those of older versions
export const describeDropped = (packets) => (typeof packets === 'number' ? `${compact.format(packets)} packets dropped` : null);

function duration(seconds) {
  if (seconds < 120) return `${seconds} s`;
  if (seconds < 7200) return `${Math.floor(seconds / 60)} min`;
  return seconds < 172800 ? `${Math.floor(seconds / 3600)} h` : `${Math.floor(seconds / 86400)} days`;
}

const IPV6 = {
  forward: { level: 'warning', text: 'Forwarded, but not examined' },
  limit: { level: 'warning', text: 'Forwarded with a limited rate, not examined' },
  drop: { level: 'good', text: 'Dropped by the switches' },
};

// How the controller is doing, as rows for the overview. Values that it does not send are left out.
export function describeHealth(health) {
  if (!health) return [];
  const rows = [];
  const add = (name, text, level = 'good') => rows.push({ name, text, level });
  const { queue, blocks } = health;
  if (queue) {
    add('Waiting incidents', `${queue.waiting}${queue.on_disk ? '' : ', only in the memory'}`, queue.waiting > 100 || !queue.on_disk ? 'warning' : 'good');
    add('Lost incidents', `${queue.lost}${queue.refused ? `, and ${queue.refused} refused` : ''}`, queue.lost || queue.refused ? 'bad' : 'good');
  }
  if (blocks) add('Block rules', `${blocks.installed}, ${blocks.dropping} of them dropping packets`);
  if (typeof health.rules === 'number') {
    add('Rules on the fullest switch', `${health.rules} of ${health.max_rules}`, health.rules >= health.max_rules * 0.8 ? 'warning' : 'good');
  }
  if (IPV6[health.ipv6]) add('IPv6', IPV6[health.ipv6].text, IPV6[health.ipv6].level);
  if (health.policy !== undefined) {
    add('Network policy', health.policy ?? 'None. Copied and changing addresses are only partly detected', health.policy ? 'good' : 'warning');
  }
  if (typeof health.uptime === 'number') {
    add('Controller', [`running for ${duration(health.uptime)}`, typeof health.memory_mb === 'number' && `${Math.round(health.memory_mb)} MB`,
      typeof health.packets_per_second === 'number' && `${Math.round(health.packets_per_second)} packets/s to examine`].filter(Boolean).join(', '));
  }
  for (const problem of health.problems ?? []) add('Problem', problem, 'bad');
  return rows;
}

// The probability is the reason of a decision only if the model has decided. Fixed limits and rules of
// the controller overrule it in both directions.
export const decidedByModel = (attack) => (attack?.reason === 'Model' || attack?.counter_deferred === true)
  && typeof attack.probability === 'number';

// Who sends the attack, as far as it is known. The sender chooses both addresses. For forged ones
// they only tell who was impersonated, so nobody must be named as the attacker.
export function describeSender({ kind, attacker_ip, attacker_mac, target_scope }) {
  if (kind === 'forged') return { name: 'Unknown', detail: `Uses the network card address ${attacker_mac}` };
  if (kind === 'new_hosts') return { name: 'Unknown', detail: 'Uses many network card addresses' };
  if (kind === 'overload') return { name: 'Unknown', detail: 'Keeps the controller busy' };
  if (kind === 'port') return { name: attacker_mac ?? 'Unknown',
    detail: target_scope === 'destination_mac' ? 'Connection attempts to the selected MAC' : 'Everything from one switch port' };
  return { name: attacker_ip ?? attacker_mac, detail: attacker_ip ? attacker_mac : '' };
}

// Mininet numbers the network cards like the hosts, so h4 has 00:00:00:00:00:04. The card tells more
// than the IP address, because floods often use the IP address of another host.
export const sendsAttack = (attacks, hostNumber) => attacks.some(({ kind, attacker_mac }) =>
  !['forged', 'new_hosts'].includes(kind) && attacker_mac === `00:00:00:00:00:0${hostNumber}`);

export function describeTarget(event) {
  const place = `Switch ${event.switches}, port ${event.ingress_port}`;
  if (event.target_scope === 'destination_mac') return `Rule MAC ${event.target_mac} · ${place}`;
  if (event.target_scope === 'switch_capacity') return `Switch capacity · ${place}`;
  if (event.target_scope === 'ingress_port') return place;
  return event.target_ip;
}
