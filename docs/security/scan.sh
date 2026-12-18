#!/usr/bin/env bash
# Runs the same set of scans against a given commit, so "before" and "after"
# results are comparable. Only local containers are scanned.
#
# Usage: docs/security/scan.sh <output-dir-name> <git-ref> <sast|deps|dast|all>
#   docs/security/scan.sh before main all
#   docs/security/scan.sh after  HEAD all
#
# "deps" (pip-audit) and "dast" need the stack to be running: docker compose up -d --build
set -uo pipefail
export MSYS_NO_PATHCONV=1 # keep Git Bash from rewriting container paths

LABEL="${1:?output directory name required}"
REF="${2:?git ref required}"
WHAT="${3:-all}"

ROOT="$(git rev-parse --show-toplevel)"
OUT="$ROOT/docs/security/$LABEL"
mkdir -p "$OUT"

SRC="$(mktemp -d)"
command -v cygpath >/dev/null && SRC="$(cygpath -m "$SRC")"
git -C "$ROOT" archive "$REF" | tar -x -C "$SRC"

if [[ "$WHAT" == sast || "$WHAT" == all ]]; then
  echo "== Semgrep ($REF)"
  docker run --rm -v "$SRC:/src:ro" -v "$OUT:/out" semgrep/semgrep:latest \
    semgrep scan --metrics=off --no-git-ignore \
    --config p/default --config p/javascript --config p/nodejs --config p/react \
    --config p/python --config p/jwt --config p/secrets --config p/owasp-top-ten \
    --config p/dockerfile --config p/docker-compose --config p/github-actions \
    --exclude 'docs/security' \
    --json-output=/out/semgrep.json --text-output=/out/semgrep.txt /src
fi

if [[ "$WHAT" == deps || "$WHAT" == all ]]; then
  for part in backend frontend; do
    echo "== npm audit: $part"
    (cd "$SRC/synguard-dashboard/$part" \
      && npm audit --package-lock-only >"$OUT/npm-audit-$part.txt" 2>&1
      npm audit --package-lock-only --json >"$OUT/npm-audit-$part.json" 2>/dev/null)
    tail -n 12 "$OUT/npm-audit-$part.txt"
  done

  echo "== pip-audit (exact versions installed in the running AI container)"
  docker exec synguard_ai pip freeze >"$OUT/pip-freeze.txt"
  docker run --rm -v "$OUT:/out" python:3.12-slim sh -c \
    "pip install -q --root-user-action=ignore pip-audit \
     && pip-audit --no-deps --disable-pip -r /out/pip-freeze.txt" \
    >"$OUT/pip-audit.txt" 2>&1
  cat "$OUT/pip-audit.txt"
fi

if [[ "$WHAT" == dast || "$WHAT" == all ]]; then
  # ZAP joins the target's network namespace, so every target is really localhost.
  zap() { # name container url
    echo "== ZAP baseline: $1 ($3)"
    docker run --rm --user root --network "container:$2" -v "$OUT:/zap/wrk" \
      zaproxy/zap-stable:latest zap-baseline.py -t "$3" \
      -J "zap-$1.json" -w "zap-$1.md" -I >"$OUT/zap-$1.log" 2>&1
    grep -E '^(WARN|FAIL|Total|PASS: .*Total)|FAIL-NEW' "$OUT/zap-$1.log"
  }
  zap frontend synguard_dashboard http://localhost:5173
  zap backend synguard_node_backend http://localhost:3001
  zap ai synguard_ai http://localhost:8000/docs
fi

rm -f "$OUT/zap.yaml" # ZAP run plan, not a result
rm -rf "${SRC:?}"
