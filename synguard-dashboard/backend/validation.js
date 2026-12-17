const net = require('net');

// Each function returns an error text, or null when the input is fine.

// bcrypt ignores everything after 72 bytes, so longer passwords are refused
// instead of being silently cut.
const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_BYTES = 72;

const isText = (value, max) => typeof value === 'string' && value.length > 0 && value.length <= max;

function checkNewPassword(password) {
    if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
        return `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`;
    }
    if (Buffer.byteLength(password) > MAX_PASSWORD_BYTES) return 'Password is too long.';
    return null;
}

function checkNewUser({ username, password, role }) {
    if (typeof username !== 'string' || !/^[A-Za-z0-9_.-]{3,32}$/.test(username)) {
        return 'Username must be 3-32 characters: letters, digits, dot, dash or underscore.';
    }
    if (role !== 'admin' && role !== 'user') return 'Role must be "admin" or "user".';
    return checkNewPassword(password);
}

// Type checks only: rules for new passwords must not lock out existing accounts.
function checkCredentials({ username, password }) {
    return isText(username, 256) && isText(password, 1024) ? null : 'Username and password are required.';
}

function checkTrafficLog({ src_ip, status, probability, detection_time, packets_per_second }) {
    // IPv4 only, like the controller. IPv6 would allow free text of any length after a "%".
    if (typeof src_ip !== 'string' || !net.isIPv4(src_ip)) return 'src_ip must be an IPv4 address.';
    if (!isText(status, 64)) return 'status is required.';
    if (typeof probability !== 'number' || !(probability >= 0 && probability <= 1)) {
        return 'probability must be a number between 0 and 1.';
    }
    if (detection_time !== undefined && !isText(detection_time, 32)) return 'detection_time must be a short text.';
    if (!Number.isFinite(packets_per_second) || packets_per_second < 0) return 'packets_per_second must be a number of 0 or more.';
    return null;
}

module.exports = { checkNewPassword, checkNewUser, checkCredentials, checkTrafficLog, isText };
