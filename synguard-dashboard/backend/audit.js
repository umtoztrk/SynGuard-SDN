// Who did what. An entry that cannot be stored, for example because a backup has locked the database, waits in
// the memory and is tried again. It keeps the time of the action.

const RETRY_SECONDS = 5;
const MAX_WAITING = 1000;

function createAudit(dbRun, { retrySeconds = RETRY_SECONDS } = {}) {
    const waiting = [];
    let lost = 0;
    let running = null;

    // One after the other, so that the entries stay in order
    async function store() {
        while (waiting.length > 0) {
            try {
                await dbRun('INSERT INTO audit_log (timestamp, action, actor, target, address) VALUES (?, ?, ?, ?, ?)', waiting[0]);
                waiting.shift();
            } catch (err) {
                console.error('[-] Audit entry could not be stored yet:', waiting[0][1], err.message);
                setTimeout(start, retrySeconds * 1000).unref();
                return;
            }
        }
    }
    function start() {
        running ??= store().finally(() => { running = null; });
    }

    return {
        add(action, actor, target, address) {
            if (waiting.length >= MAX_WAITING) {
                lost += 1;
                console.error('[-] Too many audit entries are waiting. This one is lost:', action);
                return;
            }
            waiting.push([new Date().toISOString(), action, actor, target, address]);
            start();
        },
        waiting: () => waiting.length,
        lost: () => lost,
    };
}

module.exports = { createAudit };
