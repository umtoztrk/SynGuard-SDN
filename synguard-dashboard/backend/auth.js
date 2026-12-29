const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// Both keys are sent because the UI reads "error" on some screens and "message" on others.
function fail(res, status, text) {
    return res.status(status).json({ success: false, error: text, message: text });
}

// Guards endpoints called by our own services rather than by people. Both values are
// hashed first so that timingSafeEqual gets equal lengths and reveals nothing by timing.
function requireServiceKey(expectedKey) {
    const digest = (value) => crypto.createHash('sha256').update(value).digest();
    const expected = digest(expectedKey);
    return (req, res, next) => {
        const given = digest(req.get('X-Service-Key') || '');
        if (!crypto.timingSafeEqual(given, expected)) return fail(res, 401, 'Invalid service key.');
        next();
    };
}

function createAuth({ jwtSecret, findUser }) {
    // Returns the user behind a token, or null. The signature proves who the user is;
    // the database decides whether the account still exists and which role it has now,
    // so deleting a user takes effect immediately instead of when the token expires.
    async function userFromToken(token) {
        if (typeof token !== 'string' || !token) return null;
        let payload;
        try {
            // Pinning the algorithm stops "alg: none" and algorithm-confusion tokens.
            payload = jwt.verify(token, jwtSecret, { algorithms: ['HS256'] });
        } catch {
            return null;
        }
        // Names this one login, so that a logout ends it and no other. Only tokens from older versions
        // have no ID of their own.
        const sessionId = payload.jti ?? crypto.createHash('sha256').update(token).digest('hex');
        const user = await findUser(payload.id, sessionId);
        // The version goes up when the password changes, which ends all older sessions.
        if (!user || payload.v !== user.token_version) return null;
        return { ...user, sessionId, tokenExpiresAt: payload.exp * 1000 };
    }

    const signToken = (user) => jwt.sign(
        { id: user.id, role: user.role, username: user.username, v: user.token_version },
        jwtSecret,
        { expiresIn: '8h', jwtid: crypto.randomUUID() },
    );

    async function requireAuth(req, res, next) {
        const [scheme, token] = (req.headers.authorization || '').split(' ');
        const user = scheme === 'Bearer' ? await userFromToken(token) : null;
        if (!user) return fail(res, 401, 'Please log in.');
        req.user = user;
        next();
    }

    function requireAdmin(req, res, next) {
        if (req.user.role !== 'admin') return fail(res, 403, 'Admin role required.');
        next();
    }

    return { signToken, userFromToken, requireAuth, requireAdmin };
}

module.exports = { createAuth, requireServiceKey, fail };
