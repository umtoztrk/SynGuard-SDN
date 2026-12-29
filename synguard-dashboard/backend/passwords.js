// bcrypt runs in the same four threads as SQLite. Many logins at the same time, which any user can
// cause, would hold up the storage of incidents. So at most two passwords are checked at once.
const bcrypt = require('bcrypt');

const AT_ONCE = 2;
let running = 0;
const waiting = [];

async function inTurn(work) {
    if (running >= AT_ONCE) await new Promise((resolve) => waiting.push(resolve));
    else running += 1;
    try {
        return await work();
    } finally {
        // The place is handed over directly, so that nobody can take it in between
        if (waiting.length > 0) waiting.shift()();
        else running -= 1;
    }
}

module.exports = {
    compare: (password, hash) => inTurn(() => bcrypt.compare(password, hash)),
    hash: (password) => inTurn(() => bcrypt.hash(password, 10)),
    hashSync: (password) => bcrypt.hashSync(password, 10),
};
