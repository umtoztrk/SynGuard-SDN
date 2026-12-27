// What the dashboard shows right now: the attacks and whether the detection is working. It is kept
// here, so that a page opened later, or connected again, shows the same as all others.

const { formatMs, isAttack, isCardPolicy } = require('./incidents');

// The controller reports at least every 2 seconds, and a report that fails takes up to 4 seconds.
const SILENCE_SECONDS = 8;
// Counters older than this are worthless for detecting an attack that is running now.
const MAX_MEASUREMENT_AGE = 10;
// An attack is shown at least this long after it was seen last, otherwise nobody could read it.
// One that is not blocked is seen again with every measurement, so it stays.
const ALERT_SECONDS = 10;
// How long the controller blocks an attack (BLOCK_SECONDS in limits.py)
const BLOCK_SECONDS = 60;
const MAX_RETRACTIONS = 10000;

// The rule is on the switch. "dropping": and it has something to drop. For a whole port it only limits the rate.
const isBlocked = ({ block, kind }) => block === 'installed' || block === 'dropping' || (kind === 'port' && block === 'limited');

// Everything that the controller tells about itself, except what has a place of its own
const healthOf = ({ switches, mitigation, ai_works: aiWorks, ...rest }) => rest;

// clock: milliseconds from any starting point. Not the time of day, because that can be changed.
function createLiveState(emit, clock = () => performance.now()) {
    let controller = null;
    let lastReport = 0;
    const attacks = new Map(); // Per event: what is known about it, and when it was seen last
    // Corrections remove alerts. Remember their versions during retries and database outages.
    const retractions = new Map();
    const published = {};
    const secondsSince = (time) => (clock() - time) / 1000;

    function status() {
        const state = () => {
            if (!controller || secondsSince(lastReport) > SILENCE_SECONDS) return 'no-data';
            if (controller.switches === 0) return 'no-switches';
            if (controller.oldest_measurement > MAX_MEASUREMENT_AGE) return 'delayed';
            return controller.ai_works ? 'live' : 'no-ai';
        };
        // Blocks can outlast the visible alerts. Keep enough context to name them correctly.
        const blocked = [...attacks.values()].filter((a) => isBlocked(a.shown));
        const cardBlocks = blocked.filter((a) => a.shown.card_policy).length;
        return {
            state: state(),
            switches: controller?.switches ?? 0,
            mitigation: controller?.mitigation ?? null,
            active_blocks: blocked.length,
            ...(cardBlocks ? { active_card_blocks: cardBlocks } : {}),
            // Memory, waiting incidents and so on. Old values would look like present ones.
            health: controller && secondsSince(lastReport) <= SILENCE_SECONDS ? healthOf(controller) : null,
        };
    }

    // All attacks that are going on, those that are not blocked first, then the newest
    function currentAttacks() {
        return [...attacks.values()]
            .filter((a) => secondsSince(a.lastSeen) <= ALERT_SECONDS)
            .sort((a, b) => isBlocked(a.shown) - isBlocked(b.shown) || b.first - a.first)
            .map((a) => a.shown);
    }

    // Tells the browsers only about changes
    function publish() {
        for (const [name, data] of [['system-status', status()], ['attacks', currentAttacks()]]) {
            const text = JSON.stringify(data);
            if (text !== published[name]) emit(name, data);
            published[name] = text;
        }
    }

    return {
        status,
        attacks: currentAttacks,

        // controller: how the detection is doing. events: new states of attacks, also if they could
        // not be stored yet. Old ones can be among them, if the dashboard was not reachable.
        update(report, events, stored) {
            controller = report;
            lastReport = clock();
            const accepted = new Map();
            for (const event of events) {
                const id = event.event_id;
                const revision = event.revision ?? 0; // Older controllers send no revision.
                const known = attacks.get(id);
                if (revision < (known?.revision ?? retractions.get(id)?.revision ?? 0)) continue;
                accepted.set(id, event);
                retractions.delete(id);
                if (!isAttack(event)) { // Also one that has turned out to be the victim
                    attacks.delete(id);
                    if (revision > 0) {
                        retractions.set(id, { revision, at: lastReport });
                        if (retractions.size > MAX_RETRACTIONS) retractions.delete(retractions.keys().next().value);
                    }
                    continue;
                }
                attacks.set(id, {
                    revision,
                    first: known?.first ?? clock() - event.age * 1000,
                    lastSeen: Math.max(known?.lastSeen ?? -Infinity, clock() - event.seen_ago * 1000),
                    shown: {
                        event_id: event.event_id,
                        kind: event.kind,
                        ...(isCardPolicy(event) ? { card_policy: true } : {}),
                        ...(event.counter_deferred === true ? { counter_deferred: true } : {}),
                        reason: event.reason,
                        probability: event.probability ?? null,
                        packets_per_second: event.packets_per_second ?? null,
                        attacker_ip: event.src_ip ?? null,
                        attacker_mac: event.src_mac ?? null,
                        target_ip: event.dst_ip ?? null,
                        ...(event.target_scope ? { target_scope: event.target_scope, ingress_port: event.ingress_port,
                            target_mac: event.dst_mac ?? null, switches: event.switches.join(', ') } : {}),
                        decision_time: formatMs(event.decision_ms),
                        block: event.block,
                        dropped_packets: event.dropped_packets ?? null,
                        // Legacy updates have no revision to distinguish retries from changes.
                        stored: stored || (revision > 0 && known?.revision === revision && known.shown.stored),
                    },
                });
            }
            this.tick();
            return [...accepted.values()];
        },

        // Time passes also when nothing is reported
        tick() {
            for (const [id, { at }] of retractions) {
                if (secondsSince(at) <= BLOCK_SECONDS) break;
                retractions.delete(id);
            }
            for (const [id, { lastSeen }] of attacks) if (secondsSince(lastSeen) > BLOCK_SECONDS) attacks.delete(id);
            publish();
        },
    };
}

module.exports = { createLiveState };
