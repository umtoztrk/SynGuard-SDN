// Local database operator only. No HTTP handler, password argument or environment secret.
const { createInterface } = require('node:readline/promises');
const { Writable } = require('node:stream');
const bcrypt = require('bcrypt');
const { ConfigError } = require('./config');
const { checkNewPassword } = require('./validation');

async function readPassword() {
    if (!process.stdin.isTTY) {
        let input = '';
        process.stdin.setEncoding('utf8');
        for await (const chunk of process.stdin) {
            input += chunk;
            if (input.length > 128) throw new ConfigError('Password is too long.');
        }
        return input.replace(/\r?\n$/, '');
    }
    const silent = new Writable({ write(chunk, encoding, done) { done(); } });
    const rl = createInterface({ input: process.stdin, output: silent, terminal: true, historySize: 0 });
    try {
        process.stderr.write('New password (hidden): ');
        const password = await rl.question('');
        process.stderr.write('\nConfirm password: ');
        if (password !== await rl.question('')) throw new ConfigError('Passwords do not match.');
        return password;
    } finally {
        rl.close();
        process.stderr.write('\n');
    }
}

async function recoverAccount(args, { dbGet, dbRun }) {
    const id = Number(args[0]);
    if (args.length !== 1 || !Number.isSafeInteger(id) || id < 1) {
        throw new ConfigError('Usage: node server.js recover-account <locked account id>');
    }
    const user = await dbGet('SELECT username, password, token_version FROM users WHERE id = ? AND reset_required = 1', [id]);
    if (!user) throw new ConfigError('No locked account with that id.');

    const password = await readPassword();
    const problem = checkNewPassword(password);
    if (problem) throw new ConfigError(problem);
    if (/[\r\n\0]/.test(password) || !password.trim()) throw new ConfigError('Invalid password.');
    if (await bcrypt.compare(password, user.password)) throw new ConfigError('Choose a different password.');
    const hash = await bcrypt.hash(password, 10);
    await dbRun('BEGIN IMMEDIATE');
    try {
        const { changes } = await dbRun(
            `UPDATE users SET password = ?, reset_required = 0, token_version = token_version + 1
             WHERE id = ? AND reset_required = 1 AND token_version = ?`,
            [hash, id, user.token_version]
        );
        if (!changes) throw new ConfigError('Account changed during recovery.');
        await dbRun(`INSERT INTO audit_log (timestamp, action, actor, target)
                     VALUES (?, 'account_recovered', 'local-operator', ?)`, [new Date().toISOString(), user.username]);
        await dbRun('COMMIT');
    } catch (err) {
        await dbRun('ROLLBACK');
        throw err;
    }
    console.log('Account recovered. Sign in with the new password.');
}

module.exports = { recoverAccount };
