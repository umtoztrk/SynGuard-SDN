const { test } = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcrypt');

test('at most two passwords are checked at the same time, and an error does not block the others', async (t) => {
    let running = 0, most = 0;
    t.mock.method(bcrypt, 'compare', async (password) => {
        running += 1;
        most = Math.max(most, running);
        await new Promise((resolve) => setTimeout(resolve, 5));
        running -= 1;
        if (password === 'broken') throw new Error('broken');
        return password === 'right';
    });
    const passwords = require('../passwords');
    const inputs = ['right', 'broken', 'wrong', 'broken', ...Array(20).fill('right')];
    const results = await Promise.allSettled(inputs.map((p) => passwords.compare(p, 'hash')));
    assert.equal(most, 2);
    assert.deepEqual(results.map((r) => r.value ?? r.status), inputs.map((p) => (p === 'broken' ? 'rejected' : p === 'right')));
    assert.equal(await passwords.compare('right', 'hash'), true);
});
