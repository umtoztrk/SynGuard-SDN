// The incident archive. The controller joins everything it sees of one attack within a minute, on all
// switches, to one event. Each event is one row.

// How each kind of event of the controller is called in the archive. Only attacks raise an alert.
const KINDS = {
    flood: { type: 'DDoS L4 Flood', severity: 'CRITICAL' },
    distributed: { type: 'Distributed Flood', severity: 'CRITICAL' },
    forged: { type: 'Forged IP Addresses', severity: 'CRITICAL' },
    new_hosts: { type: 'MAC Address Flood', severity: 'CRITICAL' },
    port: { type: 'Repeated Floods from a Port', severity: 'CRITICAL' },
    overload: { type: 'Controller Overload', severity: 'CRITICAL' },
    burst_candidate: { type: 'Possible Short Burst', severity: 'INFO' },
    // Found by a rule that is still being tried. Somebody should look at it, but nothing is blocked.
    slow_flood: { type: 'Possible Slow Flood', severity: 'WARNING' },
    // Traffic of a victim that looks like an attack. Stored, so that nothing is hidden silently.
    reply: { type: 'Reply to a Flood', severity: 'INFO' },
    echo: { type: 'Echo of a Flood', severity: 'INFO' },
};

const CARD_POLICY = 'Network Card Policy Violation';

// Older reports and archive rows predate card_policy. Match the controller's card
// diagnostic and its source, never just the words "network card" (also in IP alerts).
function legacyCardPolicy(reason, mac, switches) {
    if (typeof reason !== 'string' || typeof mac !== 'string') return false;
    const match = /^Network card ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) on switch (\d+), port \d+ (.+)$/i.exec(reason);
    if (!match || match[1].toLowerCase() !== mac.toLowerCase() || match[2] !== switches) return false;
    const why = match[3];
    return why === 'is not allowed there by the policy'
        || /^is not the one of this port \((?:[0-9a-f]{2}:){5}[0-9a-f]{2}\)$/i.test(why)
        || /^belongs to switch \d+, port \d+(?:, and is still in use there)?$/.test(why);
}

function isCardPolicy(event) {
    if (event.kind !== 'forged' || event.src_ip || event.dst_ip) return false;
    return event.card_policy === true || legacyCardPolicy(event.reason, event.src_mac, event.switches?.join(', '));
}

const COLUMNS = {
    event_id: 'TEXT',
    source_mac: 'TEXT',
    target_ip: 'TEXT',
    target_scope: 'TEXT',
    ingress_port: 'INTEGER',
    target_mac: 'TEXT',
    reason: 'TEXT',
    packets_per_second: 'REAL',
    switches: 'TEXT',
    block: 'TEXT',
    revision: 'INTEGER NOT NULL DEFAULT 0',
    dropped_packets: 'REAL',
    dropped_bytes: 'REAL',
    updated_at: 'TEXT',
};

// The controller reports a block that is in use every 5 seconds, and also how it has ended. After this
// silence nobody knows any more what has become of it, for example because the controller was stopped.
const SILENT_MINUTES = 5;

const formatMs = (ms) => (typeof ms === 'number' ? `${ms.toFixed(1)} ms` : null);

async function prepareIncidents({ dbAll, dbRun }) {
    await dbRun(`CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        source_ip TEXT,
        attack_type TEXT,
        severity TEXT,
        detection_time TEXT,
        probability REAL,
        user_id INTEGER,                  -- The admin who was online
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    )`);
    // Databases from older versions do not have these columns yet
    const existing = new Set((await dbAll('PRAGMA table_info(incidents)')).map((column) => column.name));
    for (const [name, type] of Object.entries(COLUMNS)) {
        if (!existing.has(name)) await dbRun(`ALTER TABLE incidents ADD COLUMN ${name} ${type}`);
    }
    await dbRun('CREATE UNIQUE INDEX IF NOT EXISTS incidents_event ON incidents (event_id)');
    await dbRun('CREATE INDEX IF NOT EXISTS incidents_time ON incidents (timestamp, id)');
}

// Resolves when the rows are really in the database. An event sent again only updates its state, and an
// older report that arrives late changes nothing. The kind can change: at first nobody knows for sure who has
// started a flood and who only answers.
// One statement for the whole report: with one per event, a slow disk needed longer than the
// controller waits, so that it sent the same events again for ever.
function storeIncidents(dbAll, events, adminId) {
    const row = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT id FROM users WHERE id = ?))";
    const now = new Date().toISOString();
    // RETURNING omits stale revisions rejected by the WHERE clause, even after a server restart.
    return dbAll(`INSERT INTO incidents (event_id, timestamp, source_ip, source_mac, target_ip, attack_type, severity,
            detection_time, probability, reason, packets_per_second, switches, block, revision, dropped_packets, dropped_bytes, updated_at,
            target_scope, ingress_port, target_mac, user_id)
        VALUES ${events.map(() => row).join(', ')}
        ON CONFLICT (event_id) DO UPDATE SET switches = excluded.switches, block = excluded.block,
            attack_type = excluded.attack_type, severity = excluded.severity,
            packets_per_second = excluded.packets_per_second, revision = excluded.revision, updated_at = excluded.updated_at,
            dropped_packets = excluded.dropped_packets, dropped_bytes = excluded.dropped_bytes
            WHERE excluded.revision >= incidents.revision RETURNING event_id`,
    events.flatMap((event) => [
        event.event_id, new Date(Date.now() - event.age * 1000).toISOString(), event.src_ip, event.src_mac, event.dst_ip,
        isCardPolicy(event) ? CARD_POLICY : KINDS[event.kind].type, KINDS[event.kind].severity, formatMs(event.decision_ms),
        typeof event.probability === 'number' ? event.probability * 100 : null,
        event.reason, event.packets_per_second, event.switches.join(', '), event.block,
        event.revision ?? 0, event.dropped_packets, event.dropped_bytes, now,
        event.target_scope ?? null, event.ingress_port ?? null, event.dst_mac ?? null, adminId,
    ]));
}

// Newest attacks on top, 100 at a time, starting after the row "before". The time counts and not the id,
// because incidents can arrive late.
async function readIncidents(dbAll, before) {
    const rows = await dbAll(`SELECT id, timestamp, source_ip, attack_type, severity, detection_time, probability, user_id, event_id, source_mac,
            target_ip, target_scope, ingress_port, target_mac, reason, packets_per_second, switches, dropped_packets, dropped_bytes, updated_at,
            CASE WHEN updated_at < ? AND (block IN ('pending', 'installed', 'dropping') OR block = 'limited' AND attack_type = ?)
                THEN 'unknown' ELSE block END AS block
        FROM incidents
        WHERE ? IS NULL OR (timestamp, id) < (SELECT timestamp, id FROM incidents WHERE id = ?)
        ORDER BY timestamp DESC, id DESC LIMIT 100`,
    [new Date(Date.now() - SILENT_MINUTES * 60_000).toISOString(), KINDS.port.type, before, before]);
    // Preserve the original evidence on disk. Only correct what the operator sees.
    return rows.map(({ target_scope, ingress_port, target_mac, ...row }) => {
        if (target_scope) return { ...row, target_scope, ingress_port, target_mac };
        if (row.attack_type === KINDS.forged.type && !row.source_ip && !row.target_ip
            && legacyCardPolicy(row.reason, row.source_mac, row.switches)) row.attack_type = CARD_POLICY;
        return row;
    });
}

// Deletes the oldest rows above the limit, first those that are no attacks, and warnings before attacks. Resolves with their number.
async function limitIncidents(dbRun, limit) {
    const { changes } = await dbRun(`DELETE FROM incidents WHERE id IN (
        SELECT id FROM incidents ORDER BY severity = 'INFO' DESC, severity = 'WARNING' DESC, timestamp, id
        LIMIT max(0, (SELECT count(*) FROM incidents) - ?))`, [limit]);
    return changes;
}

const isAttack = (event) => KINDS[event.kind].severity === 'CRITICAL';
// The controller has only seen something. It has done nothing, and the model was not asked.
const isObservation = (event) => ['burst_candidate', 'slow_flood'].includes(event.kind);

module.exports = { prepareIncidents, storeIncidents, readIncidents, limitIncidents, isAttack, isObservation, isCardPolicy, formatMs };
