const { rateLimit, ipKeyGenerator } = require('express-rate-limit');

// Only failed attempts count, so normal use never runs into these limits.
const failedAttempts = (limit, keyGenerator) => rateLimit({
    windowMs: 15 * 60 * 1000,
    limit,
    keyGenerator,
    skipSuccessfulRequests: true,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (req, res) => {
        const text = 'Too many failed attempts. Please try again later.';
        res.status(429).json({ success: false, error: text, message: text });
    },
});

const ip = (req) => ipKeyGenerator(req.ip);

// Behind Docker every client can share one address. Limiting each account separately
// keeps one user's typos from locking out the others; the wider limit stops an attacker
// who tries one password on many accounts.
const loginLimits = [
    failedAttempts(50, ip),
    failedAttempts(10, (req) => `${ip(req)}|${String(req.body?.username).slice(0, 64)}`),
];

// Runs after authentication, so it can count per account.
const passwordChangeLimit = failedAttempts(10, (req) => `user:${req.user.id}`);

module.exports = { loginLimits, passwordChangeLimit };
