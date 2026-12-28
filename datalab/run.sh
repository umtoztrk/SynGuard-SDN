#!/usr/bin/env bash
# Records sessions of the data set. Each one runs in two containers of its own without any network: the AI service, and a lab with
# Mininet, Open vSwitch and the controller. Nothing can leave them.
#
# Usage: datalab/run.sh <session> [<session> ...]       for example: datalab/run.sh tree-calm-101 chain-calm-104
#   PARALLEL  how many sessions at the same time (default 1)
#   OUTPUT    provisioned primary archive, ARCHIVE_BACKUP is the separate backup
#   SWITCH_SETTINGS=off  records with Open vSwitch as it is, without switch_settings.py
#   LEAST_FREE_GB  does not start another session below this free space (default 20)
set -euo pipefail
export MSYS_NO_PATHCONV=1
[ $# -gt 0 ] || { sed -n 2,9p "$0"; exit 1; }
path() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
ROOT="$(path "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)")"
# PF1 is kept out of the pilot and may never replace an earlier observation.
check_pf1=0
if [[ $1 == --check-preflight ]]; then check_pf1=1; shift; fi
pf1=0
for name in "$@"; do
  if [[ $name == pf1-* ]]; then pf1=1; fi
done
if ((pf1)); then
  [[ ${PARALLEL-1} == 1 && ${MITIGATION-monitor} == monitor && ${SECONDS_OF_SESSION-600} == 600 &&
     ${TELEMETRY-counters,record,features} == counters,record,features && ${SWITCH_SETTINGS-on} == on ]] ||
    { echo "PF1 requires serial monitor observations with the frozen settings" >&2; exit 2; }
  OUTPUT="${OUTPUT:-$ROOT/datasets/preflight}"
  if ((!check_pf1)) && [[ $OUTPUT == "$ROOT/datasets/preflight" ]]; then echo "Use a dedicated archive" >&2; exit 2; fi
  declare -A requested=()
  for name in "$@"; do
    [[ $name =~ ^pf1-(tree|chain|single|routed)-calm-[12]$ ]] ||
      { echo "PF1 accepts only its ordinary IDs" >&2; exit 2; }
    [[ -z ${requested[$name]+x} && ! -e $OUTPUT/$name && ! -L $OUTPUT/$name ]] ||
      { echo "Duplicate PF1 observation: $name" >&2; exit 2; }
    requested[$name]=1
  done
  if [[ $OUTPUT == "$ROOT/datasets/pilot" || ( -d $OUTPUT && $OUTPUT -ef "$ROOT/datasets/pilot" ) ]]; then
    echo "PF1 requires a separate output directory" >&2; exit 2
  fi
fi
if ((check_pf1)); then
  ((pf1)) || { echo "Expected PF1 ordinary IDs" >&2; exit 2; }
  echo "PF1 argument check only. No containers or recordings started."
  exit 0
fi
# No Docker operations before admission. Source staging never contains evidence.
: "${OUTPUT:?Set OUTPUT to a provisioned archive}" "${ARCHIVE_BACKUP:?Set ARCHIVE_BACKUP}"
export OUTPUT="$(path "$OUTPUT")" ARCHIVE_BACKUP="$(path "$ARCHIVE_BACKUP")"
export PARALLEL="${PARALLEL:-1}" PYTHONDONTWRITEBYTECODE=1
cd "$ROOT"
python -B -m datalab.launch --check "$@"
SRC="$(path "$(mktemp -d)")"; trap 'rm -rf "${SRC:?}"' EXIT
COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
mkdir "$SRC/image" "$SRC/ai" "$SRC/lab" "$SRC/lab/telemetry" "$SRC/lab/datalab"
cp "$ROOT"/{constraints.txt,requirements-dataset.txt} "$ROOT/datalab/Dockerfile" "$SRC/image/"
cp "$ROOT"/{Dockerfile,constraints.txt,requirements.txt,api_server_xgboost.py,inference_api.py,control_channel.py,xgboost_model.json} "$SRC/ai/"
cp "$ROOT"/*.py "$SRC/lab/"
cp "$ROOT"/telemetry/*.py "$SRC/lab/telemetry/"
cp "$ROOT"/datalab/{*.py,preflight_catalog.json,run.sh} "$SRC/lab/datalab/"
IS_CHANGED="$(git -C "$ROOT" status --porcelain -- '*.py' datalab telemetry Dockerfile constraints.txt requirements.txt requirements-dataset.txt xgboost_model.json)"
[[ "$COMMIT" == "$(git -C "$ROOT" rev-parse HEAD)" ]] || { echo "Commit changed during staging" >&2; exit 2; }
export COMMIT IS_CHANGED="${IS_CHANGED:+yes}"
# Run the supervisor from the same snapshot as the lab and bind immutable image IDs.
(cd "$SRC/lab"
SYNGUARD_STAGE_SHA256="$(python -B -m datalab.versions "$SRC/lab")"
docker build -q --iidfile "$SRC/lab.id" "$SRC/image" >/dev/null
docker build -q --iidfile "$SRC/ai.id" "$SRC/ai" >/dev/null
export SYNGUARD_STAGE_SHA256 SYNGUARD_LAB_IMAGE="$(<"$SRC/lab.id")" SYNGUARD_AI_IMAGE="$(<"$SRC/ai.id")"
python -B -m datalab.launch "$SRC/lab" "$@")
