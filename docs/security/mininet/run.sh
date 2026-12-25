#!/usr/bin/env bash
# Runs scenario.py with real Mininet traffic against a running AI service container.
# The network traffic, including the attacks, stays inside the lab container. The AI service
# reports its results to the dashboard as usual, so the attacks are stored there as incidents.
#
# Usage: docs/security/mininet/run.sh <git-ref> <scenario> [ai-container]   (default: synguard_ai)
#   docker compose up -d --build && docs/security/mininet/run.sh HEAD basic
# Scenarios: basic, forged, misuse, hide, control, evade, turn, pairs, users, recover, monitor, blocks. See scenario.py.
# Settings of the controller, if the version knows them:
#   NETWORK_POLICY  a file in policies/, or empty for none. Default: start-topology.json, for users example-router.json
#   MITIGATION      block or monitor. Default: monitor for the scenario monitor, otherwise block
#   IPV6            forward, limit or drop
#   SWITCH_SETTINGS off: Open vSwitch as it is, without switch_settings.py
set -euo pipefail
export MSYS_NO_PATHCONV=1
REF="${1:?git ref required}"; SCENARIO="${2:?name of a scenario}"; AI="${3:-synguard_ai}"
case "$SCENARIO" in users) FILE=example-router.json;; *) FILE=start-topology.json;; esac
FILE="${NETWORK_POLICY-$FILE}"
case "$SCENARIO" in monitor) MODE="${MITIGATION:-monitor}";; *) MODE="${MITIGATION:-block}";; esac
ROOT="$(git rev-parse --show-toplevel)"
SRC="$(mktemp -d)"; command -v cygpath >/dev/null && SRC="$(cygpath -m "$SRC")"
# Older versions are a single file
mapfile -t FILES < <(git -C "$ROOT" ls-tree -r --name-only "$REF" | grep -E '^((telemetry/)?[a-z_]+\.py|policies/.*\.json)$' | grep -vE '^(api_server|custom_topo|mininet_run)')
git -C "$ROOT" archive "$REF" "${FILES[@]}" | tar -x -C "$SRC"
AUTH=()
if git -C "$ROOT" cat-file -e "$REF:control_channel.py" 2>/dev/null; then
  # Pass only the controller credential, never the full .env or a secret in argv.
  CONTROLLER_API_KEY="$(cd "$ROOT" && python3 -c 'from control_channel import host_key; print(host_key())')"
  export CONTROLLER_API_KEY
  AUTH=(-e CONTROLLER_API_KEY)
fi
SETTINGS=(-e "MITIGATION=$MODE" -e EVENT_STORE=/tmp/events.db)
[ -z "${IPV6:-}" ] || SETTINGS+=(-e "IPV6=$IPV6")
[ -z "$FILE" ] || [ ! -e "$SRC/policies/$FILE" ] || SETTINGS+=(-e "NETWORK_POLICY=policies/$FILE")
cp "$ROOT/constraints.txt" "$ROOT"/docs/security/mininet/{Dockerfile,scenario.py} "$SRC/"
docker build -q -t synguard-mininet "$SRC" >/dev/null

# The controller calls 127.0.0.1:8000, so the lab shares the network of the AI service
LAB="$(docker run -d --rm --privileged --network "container:$AI" -v /lib/modules:/lib/modules:ro \
  -v "$SRC:/lab:ro" "${AUTH[@]}" "${SETTINGS[@]}" -e PYTHONUNBUFFERED=1 -e PYTHONDONTWRITEBYTECODE=1 synguard-mininet sleep infinity)"
# Virtual links live in the network of the AI container and would survive the lab
trap 'docker exec "$LAB" mn -c >/dev/null 2>&1; docker rm -f "$LAB" >/dev/null; rm -rf "${SRC:?}"' EXIT
docker exec "$LAB" sh -c 'modprobe openvswitch; mkdir -p /var/run/openvswitch; if [ -f /lab/switch_settings.py ] && [ "$1" != off ]; then MALLOC_ARENA_MAX=1 /usr/share/openvswitch/scripts/ovs-ctl --system-id=random start; python /lab/switch_settings.py on; else /usr/share/openvswitch/scripts/ovs-ctl --system-id=random start; fi; mn -c' sh "${SWITCH_SETTINGS:-on}" >/dev/null 2>&1
if grep -q '__main__' "$SRC/sdn_controller.py"; then START="python sdn_controller.py"; else START="/old/bin/osken-manager sdn_controller.py"; fi
docker exec -d "$LAB" sh -c "cd /lab && $START > /tmp/controller.log 2>&1"
sleep 6
echo "# controller: $(git -C "$ROOT" rev-parse --short "$REF"), started with: $START, $MODE, policy: ${FILE:-none}"
docker exec "$LAB" /usr/bin/python3 scenario.py "$SCENARIO" 2>&1 | grep -v 'Error setting resource limits'
echo "# rules installed by the controller"
docker exec "$LAB" sh -c "grep -a DEFENSE /tmp/controller.log | sed 's/.*DEFENSE\] //' | sort | uniq -c | sort -rn | head -12; grep -aiE 'error|traceback' /tmp/controller.log | sort | uniq -c | head -5"
