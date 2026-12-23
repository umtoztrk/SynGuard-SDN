// Keeps the tables below a fixed size, so that an attacker who causes incidents or failed logins for weeks
// cannot fill the disk. Deleting is logged.

const DEFAULTS = { incidents: 100_000, audit_log: 100_000 };
const CHECK_AFTER = 500; // New incidents
const CHECK_MINUTES = 60;

function createRetention({ dbGet, dbRun, limitIncidents, limits, onDeleted, defaults = DEFAULTS }) {
    const allowed = { ...defaults };
    const deleted = { incidents: 0, audit_log: 0 };
    let added = 0;
    let running = null;

    const count = async (table) => (await dbGet(`SELECT count(*) AS count FROM ${table}`)).count;

    async function check() {
        const work = {
            incidents: () => limitIncidents(dbRun, allowed.incidents),
            // Failed logins first: everybody can cause them
            audit_log: async () => (await dbRun(`DELETE FROM audit_log WHERE id IN (
                SELECT id FROM audit_log ORDER BY action = 'login_failed' DESC, id
                LIMIT max(0, (SELECT count(*) FROM audit_log) - ?))`, [allowed.audit_log])).changes,
        };
        for (const [table, limit] of Object.entries(work)) {
            const gone = await limit();
            deleted[table] += gone;
            if (gone > 0) {
                console.log(`[+] ${gone} old rows deleted from ${table}. The limit is ${allowed[table]}.`);
                onDeleted(table, gone);
            }
        }
    }
    // A failure is tried again with the next check
    const start = () => {
        running ??= check().catch((err) => console.error('[-] Old rows could not be deleted:', err.message)).finally(() => { running = null; });
        return running;
    };

    return {
        // An archive that is already larger was allowed to be so until now. It only stops growing, unless the
        // operator has set a limit.
        async start() {
            for (const table of Object.keys(allowed)) allowed[table] = limits[table] ?? Math.max(defaults[table], await count(table));
            await start();
            setInterval(start, CHECK_MINUTES * 60_000).unref();
        },
        added(rows) {
            added += rows;
            if (added < CHECK_AFTER) return;
            added = 0;
            start();
        },
        async state() {
            return {
                incidents: await count('incidents'), max_incidents: allowed.incidents, deleted_incidents: deleted.incidents,
                audit_entries: await count('audit_log'), max_audit_entries: allowed.audit_log,
            };
        },
    };
}

module.exports = { createRetention };
