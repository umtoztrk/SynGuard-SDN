const net = require('net');
const { isObservation } = require('./incidents');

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

const optional = (check) => (value) => value === undefined || value === null || check(value);
const isNumber = (max) => (value) => typeof value === 'number' && value >= 0 && value <= max;
// IPv4 only, like the controller. IPv6 would allow free text of any length after a "%".
const isIp = (value) => typeof value === 'string' && net.isIPv4(value);
const isSwitch = (value) => typeof value === 'string' && /^\d{1,20}$/.test(value);
const isOneOf = (...values) => (value) => values.includes(value);
const isList = (max, check) => (value) => Array.isArray(value) && value.length <= max && value.every(check);
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

const isPlainText = (max) => (value) => typeof value === 'string' && value.length <= max && /^[\x20-\x7e]+$/.test(value);
// An object in which every listed value must be right
const isRecord = (rules) => (value) => isObject(value) && Object.keys(rules).every((key) => rules[key](value[key]));

// What a report of the controller may contain (see as_report and _health in reporting.py, and _chart in detection.py).
// "optional" is also for older controllers, which do not send these values.
const MEASUREMENT = {
    switch: isSwitch,
    src_ip: isIp,
    dst_ip: isIp,
    result: isOneOf('ALLOW', 'DROP', 'ECHO'),
    packets_per_second: isNumber(1e12),
    probability: optional(isNumber(1)),
};
const isMac = (value) => typeof value === 'string' && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(value);
function validTarget(e) {
    if (e.target_scope == null) return e.ingress_port == null && e.dst_mac == null;
    if (!Number.isInteger(e.ingress_port) || e.ingress_port < 1 || e.ingress_port > 0xffffffff
        || e.switches.length !== 1 || e.dst_ip) return false;
    if (e.target_scope === 'destination_mac') return e.kind === 'port' && isMac(e.dst_mac);
    if (e.dst_mac != null) return false;
    if (e.target_scope === 'switch_capacity') return e.kind === 'overload';
    return e.target_scope === 'ingress_port' && ['port', 'overload'].includes(e.kind);
}
const EVENT = {
    event_id: (value) => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value),
    kind: isOneOf('flood', 'distributed', 'forged', 'port', 'new_hosts', 'overload', 'reply', 'echo', 'burst_candidate', 'slow_flood'),
    revision: optional(isNumber(1e12)),
    reason: isPlainText(200),
    age: isNumber(1e9),
    seen_ago: isNumber(1e9),
    src_mac: optional(isMac),
    src_ip: optional(isIp),
    dst_ip: optional(isIp),
    packets_per_second: optional(isNumber(1e12)),
    probability: optional(isNumber(1)),
    decision_ms: optional(isNumber(1e9)),
    dropped_packets: optional(isNumber(1e18)),
    dropped_bytes: optional(isNumber(1e18)),
    block: isOneOf('pending', 'installed', 'dropping', 'expired', 'failed', 'missing', 'monitor', 'limited', 'none'),
    switches: isList(1000, isSwitch),
};
const count = (n) => Number.isSafeInteger(n) && n >= 0;
const isPollTiming = isRecord({
    total: count, pending: count, ready: count, late: count, missing: count, invalid: count, unmeasured: count,
    stale: optional(count),
    last: optional(isRecord({
        sequence: count, switch: isSwitch, flow_xid: count, port_xid: count, requested: isNumber(1e12),
        port_sent_ms: isNumber(1e12), flow_ms: isNumber(1e12), port_ms: optional(isNumber(1e12)),
        paired_ms: optional(isNumber(1e12)),
        cutoff_ms: isNumber(1e12), outcome: isOneOf('ready', 'late', 'missing', 'invalid', 'stale'),
    })),
});
const CONTROLLER = {
    port_timing: optional(isPollTiming),
    switches: isNumber(1e6),
    oldest_measurement: isNumber(1e9),
    ai_works: isOneOf(true, false),
    mitigation: isOneOf('block', 'monitor'),
    uptime: optional(isNumber(1e10)),
    memory_mb: optional(isNumber(1e9)),
    packets_per_second: optional(isNumber(1e9)),
    queue: optional(isRecord({ waiting: isNumber(1e9), lost: isNumber(1e12), refused: isNumber(1e12), on_disk: isOneOf(true, false) })),
    blocks: optional(isRecord({ installed: isNumber(1e6), dropping: isNumber(1e6) })),
    rules: optional(isNumber(1e9)),
    max_rules: optional(isNumber(1e9)),
    ipv6: optional(isOneOf('forward', 'limit', 'drop')),
    policy: optional(isPlainText(255)),
    problems: optional(isList(10, isPlainText(200))),
};
const NEEDED = ['switches', 'oldest_measurement', 'ai_works', 'mitigation'];

// What the controller tells about itself must not be a reason to refuse its incidents. So a value that is not valid is
// left out, and the dashboard names it. Only without the first four nothing works.
function cleanController(controller) {
    if (!isObject(controller)) return controller;
    const wrong = Object.keys(CONTROLLER).filter((key) => !NEEDED.includes(key) && !CONTROLLER[key](controller[key]));
    if (wrong.length === 0) return controller;
    const problems = wrong.includes('problems') ? [] : controller.problems ?? [];
    const clean = Object.fromEntries(Object.entries(controller).filter(([key]) => !wrong.includes(key)));
    return { ...clean, problems: [...problems.slice(0, 9), `The controller sends values that are not valid: ${wrong.join(', ')}`] };
}

function checkReport({ measurements, events, controller }) {
    const problemIn = (name, rules, value) => {
        if (!isObject(value)) return `${name} must be an object.`;
        const wrong = Object.keys(rules).find((key) => !rules[key](value[key]));
        return wrong ? `${name}.${wrong} is not valid.` : null;
    };
    if (!isList(500, isObject)(measurements)) return 'measurements must be a list of at most 500 objects.';
    if (!isList(100, isObject)(events)) return 'events must be a list of at most 100 objects.';
    return problemIn('controller', CONTROLLER, controller)
        || measurements.reduce((problem, m) => problem || problemIn('measurement', MEASUREMENT, m), null)
        || events.reduce((problem, e) => problem || problemIn('event', EVENT, e), null)
        || (events.some((e) => !validTarget(e)) ? 'Invalid decision target.' : null)
        || (events.some((e) => isObservation(e) && (e.block !== 'none' || e.probability != null))
            ? 'A burst candidate or a slow flood is only an observation.' : null)
        || (events.some((e) => e.counter_deferred !== undefined && (e.counter_deferred !== true
            || e.kind !== 'flood' || e.block !== 'none' || typeof e.probability !== 'number'))
            ? 'event.counter_deferred is not valid.' : null)
        || (events.some((e) => e.card_policy !== undefined
            && (e.card_policy !== true || e.kind !== 'forged' || !e.src_mac || e.src_ip || e.dst_ip))
            ? 'event.card_policy is not valid.' : null);
}

module.exports = { checkNewPassword, checkNewUser, checkCredentials, checkReport, cleanController, isText };
