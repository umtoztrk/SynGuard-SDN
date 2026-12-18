const { rateLimit, ipKeyGenerator } = require('express-rate-limit');

// Counts only answers with the status that means "wrong password", so normal use never
// runs into the limits.
const wrongPasswords = (wrongPasswordStatus, limit, keyGenerator) => rateLimit({
    windowMs: 15 * 60 * 1000,
    limit,
    keyGenerator,
    skipSuccessfulRequests: true,
    requestWasSuccessful: (req, res) => res.statusCode !== wrongPasswordStatus,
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
// who tries one password on many accounts. Malformed requests must be rejected before
// this point: they would lock people out without a single guess, and any website the user
// visits can send them (CORS hides the answer but does not stop a simple request).
const loginLimits = [
    wrongPasswords(401, 50, ip),
    wrongPasswords(401, 10, (req) => `${ip(req)}|${req.body.username}`),
];

// Runs after authentication, so it can count per account. A wrong current password is
// answered with 400 here, because 401 would end the session in the browser.
const passwordChangeLimit = wrongPasswords(400, 10, (req) => `user:${req.user.id}`);

module.exports = { loginLimits, passwordChangeLimit };
