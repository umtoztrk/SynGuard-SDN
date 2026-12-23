// All settings come from the environment. Missing or unsafe values stop the
// server at startup instead of silently falling back to a known default.

const { checkNewUser } = require('./validation');

// Published in this repository's git history, so they can never be trusted again.
const LEAKED_SECRETS = ['synguard-super-secret-key-123'];

class ConfigError extends Error {}

function requireSecret(env, name) {
    const value = env[name];
    const hint = `Generate one with: node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`;
    if (!value) throw new ConfigError(`${name} is not set. ${hint}`);
    if (LEAKED_SECRETS.includes(value)) throw new ConfigError(`${name} uses a value that is public in git history. ${hint}`);
    if (value.length < 32) throw new ConfigError(`${name} must be at least 32 characters long. ${hint}`);
    return value;
}

// Only needed while the database has no users, so this is checked on first start.
function initialAdmin(env) {
    const username = env.ADMIN_USERNAME || '';
    const password = env.ADMIN_PASSWORD || '';
    if (!username || !password) {
        throw new ConfigError('The database has no users. Set ADMIN_USERNAME and ADMIN_PASSWORD to create the first admin.');
    }
    const problem = checkNewUser({ username, password, role: 'admin' });
    if (problem) throw new ConfigError(`ADMIN_USERNAME / ADMIN_PASSWORD: ${problem}`);
    return { username, password };
}

function parsePort(value) {
    const port = Number(value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new ConfigError('PORT must be a number from 1 to 65535.');
    return port;
}

// Number of reverse proxies in front of the server. Too high a number lets clients invent
// their own address with an X-Forwarded-For header, so nothing is trusted by default.
function parseProxyCount(value) {
    const count = Number(value);
    if (!Number.isInteger(count) || count < 0 || count > 10) throw new ConfigError('TRUST_PROXY must be the number of reverse proxies (0 to 10).');
    return count;
}

// How many rows a table may have. The oldest are deleted above it, so 0 for "all" does not exist.
function parseLimit(env, name) {
    if (env[name] === undefined || env[name] === '') return null;
    const limit = Number(env[name]);
    if (!Number.isInteger(limit) || limit < 1000 || limit > 10_000_000) throw new ConfigError(`${name} must be a whole number from 1000 to 10000000.`);
    return limit;
}

// Browsers send the origin without a path or trailing slash. Anything else would never
// match and lock the dashboard out, so it is reported here instead.
function parseOrigins(value) {
    const origins = value.split(',').map((o) => o.trim()).filter(Boolean);
    const isOrigin = (o) => URL.canParse(o) && new URL(o).origin === o;
    const wrong = origins.find((o) => !isOrigin(o));
    if (wrong) {
        throw new ConfigError(`CORS_ORIGIN must list exact origins such as http://localhost:5173 (no "*", path or trailing slash), got "${wrong}".`);
    }
    return origins;
}

function loadConfig(env = process.env) {
    const jwtSecret = requireSecret(env, 'JWT_SECRET');
    const serviceApiKey = requireSecret(env, 'SERVICE_API_KEY');
    // With one shared value, the AI service could sign admin tokens.
    if (jwtSecret === serviceApiKey) throw new ConfigError('JWT_SECRET and SERVICE_API_KEY must be different.');

    return {
        port: parsePort(env.PORT || 3001),
        // Without Docker the server must not be open to the network by accident
        host: env.LISTEN_ADDRESS || '127.0.0.1',
        trustProxy: parseProxyCount(env.TRUST_PROXY || 0),
        dbPath: env.DB_PATH || './db_data/synguard.db',
        incidentLimit: parseLimit(env, 'INCIDENT_LIMIT'),
        auditLimit: parseLimit(env, 'AUDIT_LIMIT'),
        jwtSecret,
        serviceApiKey,
        corsOrigins: parseOrigins(env.CORS_ORIGIN || 'http://localhost:5173,http://127.0.0.1:5173'),
    };
}

module.exports = { loadConfig, initialAdmin, ConfigError };
