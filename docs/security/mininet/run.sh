#!/usr/bin/env bash
# Runs scenario.py with real Mininet traffic against a running AI service container.
# The network traffic, including the attacks, stays inside the lab container. The AI service
# reports its results to the dashboard as usual, so the attacks are stored there as incidents.
#
# Usage: docs/security/mininet/run.sh <git-ref> <basic|forged|misuse|hide|control> [ai-container]   (default: synguard_ai)
#   docker compose up -d --build && docs/security/mininet/run.sh HEAD basic
set -euo pipefail
export MSYS_NO_PATHCONV=1
REF="${1:?git ref required}"; SCENARIO="${2:?basic, forged, misuse, hide or control}"; AI="${3:-synguard_ai}"
ROOT="$(git rev-parse --show-toplevel)"
SRC="$(mktemp -d)"; command -v cygpath >/dev/null && SRC="$(cygpath -m "$SRC")"
git -C "$ROOT" archive "$REF" sdn_controller.py | tar -x -C "$SRC"
AUTH=()
if git -C "$ROOT" cat-file -e "$REF:control_channel.py" 2>/dev/null; then
  git -C "$ROOT" archive "$REF" control_channel.py | tar -x -C "$SRC"
  # Pass only the controller credential, never the full .env or a secret in argv.
  CONTROLLER_API_KEY="$(cd "$ROOT" && python3 -c 'from control_channel import host_key; print(host_key())')"
  export CONTROLLER_API_KEY
  AUTH=(-e CONTROLLER_API_KEY)
fi
cp "$ROOT/constraints.txt" "$ROOT"/docs/security/mininet/{Dockerfile,scenario.py} "$SRC/"
docker build -q -t synguard-mininet "$SRC" >/dev/null

# The controller calls 127.0.0.1:8000, so the lab shares the network of the AI service
LAB="$(docker run -d --rm --privileged --network "container:$AI" -v /lib/modules:/lib/modules:ro \
  -v "$SRC:/lab:ro" "${AUTH[@]}" -e PYTHONUNBUFFERED=1 -e PYTHONDONTWRITEBYTECODE=1 synguard-mininet sleep infinity)"
# Virtual links live in the network of the AI container and would survive the lab
trap 'docker exec "$LAB" mn -c >/dev/null 2>&1; docker rm -f "$LAB" >/dev/null; rm -rf "${SRC:?}"' EXIT
docker exec "$LAB" sh -c 'modprobe openvswitch; mkdir -p /var/run/openvswitch; /usr/share/openvswitch/scripts/ovs-ctl --system-id=random start; mn -c' >/dev/null 2>&1
if grep -q '__main__' "$SRC/sdn_controller.py"; then START="python sdn_controller.py"; else START="/old/bin/osken-manager sdn_controller.py"; fi
docker exec -d "$LAB" sh -c "cd /lab && $START > /tmp/controller.log 2>&1"
sleep 6
echo "# controller: $(git -C "$ROOT" rev-parse --short "$REF"), started with: $START"
docker exec "$LAB" /usr/bin/python3 scenario.py "$SCENARIO" 2>&1 | grep -v 'Error setting resource limits'
echo "# rules installed by the controller"
docker exec "$LAB" sh -c "grep -a DEFENSE /tmp/controller.log | sed 's/.*DEFENSE\] //' | sort | uniq -c | sort -rn | head -12; grep -aiE 'error|traceback' /tmp/controller.log | sort | uniq -c | head -5"
