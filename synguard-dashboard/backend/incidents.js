// The incident archive. The controller joins everything it sees of one attack within a minute, on all
// switches, to one event. Each event is one row.

// How each kind of event of the controller is called in the archive. Only attacks raise an alert.
const KINDS = {
    flood: { type: 'DDoS L4 Flood', severity: 'CRITICAL' },
    distributed: { type: 'Distributed Flood', severity: 'CRITICAL' },
    forged: { type: 'Forged IP Addresses', severity: 'CRITICAL' },
    new_hosts: { type: 'MAC Address Flood', severity: 'CRITICAL' },
    overload: { type: 'Controller Overload', severity: 'CRITICAL' },
    // Traffic of a victim that looks like an attack. Stored, so that nothing is hidden silently.
    reply: { type: 'Reply to a Flood', severity: 'INFO' },
    echo: { type: 'Echo of a Flood', severity: 'INFO' },
};

const COLUMNS = {
    event_id: 'TEXT',
    source_mac: 'TEXT',
    target_ip: 'TEXT',
    reason: 'TEXT',
    packets_per_second: 'REAL',
    switches: 'TEXT',
    block: 'TEXT',
};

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

// Resolves when the rows are really in the database. An event sent again only updates its state.
// One statement for the whole report: with one per event, a slow disk needed longer than the
// controller waits, so that it sent the same events again for ever.
function storeIncidents(dbRun, events, adminId) {
    const row = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT id FROM users WHERE id = ?))";
    return dbRun(`INSERT INTO incidents (event_id, timestamp, source_ip, source_mac, target_ip, attack_type, severity,
            detection_time, probability, reason, packets_per_second, switches, block, user_id)
        VALUES ${events.map(() => row).join(', ')}
        ON CONFLICT (event_id) DO UPDATE SET switches = excluded.switches, block = excluded.block,
            packets_per_second = excluded.packets_per_second`,
    events.flatMap((event) => [
        event.event_id, new Date(Date.now() - event.age * 1000).toISOString(), event.src_ip, event.src_mac, event.dst_ip,
        KINDS[event.kind].type, KINDS[event.kind].severity, formatMs(event.decision_ms),
        typeof event.probability === 'number' ? event.probability * 100 : null,
        event.reason, event.packets_per_second, event.switches.join(', '), event.block, adminId,
    ]));
}

const isAttack = (event) => KINDS[event.kind].severity === 'CRITICAL';

module.exports = { prepareIncidents, storeIncidents, isAttack, formatMs };
