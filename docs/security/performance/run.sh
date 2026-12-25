#!/usr/bin/env bash
# Measures how many new conversations per second the controller handles, with switches.py. Everything stays inside one
# container without a network. The AI service is missing there, so the fixed rules decide.
# Usage: docs/security/performance/run.sh <git-ref> [seconds] [conversations per second, 0: as many as possible]
#   TELEMETRY=counters,record,features measures the cost of the telemetry as well, see telemetry/feed.py
set -euo pipefail
export MSYS_NO_PATHCONV=1
REF="${1:?git ref required}"; ROOT="$(git rev-parse --show-toplevel)"; SRC="$(mktemp -d)"; command -v cygpath >/dev/null && SRC="$(cygpath -m "$SRC")"
trap 'rm -rf "${SRC:?}"' EXIT
mkdir "$SRC/image"; cp "$ROOT/constraints.txt" "$ROOT/docs/security/mininet/Dockerfile" "$SRC/image/"
docker build -q -t synguard-mininet "$SRC/image" >/dev/null
mapfile -t FILES < <(git -C "$ROOT" ls-tree -r --name-only "$REF" | grep -E '^(telemetry/)?[a-z_]+\.py$' | grep -vE '^(api_server|custom_topo|mininet_run)')
git -C "$ROOT" archive "$REF" "${FILES[@]}" | tar -x -C "$SRC"
cp "$ROOT"/docs/security/performance/{switches.py,benchmark.json} "$ROOT/docs/research/stage-3b/analysis/steady_rules.py" "$SRC/"
KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))' 2>/dev/null || python -c 'import secrets; print(secrets.token_hex(32))')"
echo "# controller: $(git -C "$ROOT" rev-parse --short "$REF")"
docker run --rm --network none -v "$SRC:/lab:ro" -e CONTROLLER_API_KEY="$KEY" -e EVENT_STORE=/tmp/events.db -e NETWORK_POLICY=benchmark.json \
  -e TELEMETRY="${TELEMETRY:-}" -e TELEMETRY_FOLDER=/tmp/telemetry \
  -e STEADY="${STEADY:-0}" -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONUNBUFFERED=1 synguard-mininet sh -c "python sdn_controller.py >/tmp/controller.log 2>&1 & sleep 3; python switches.py ${2:-15} ${3:-0}"
