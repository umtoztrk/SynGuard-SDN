#!/usr/bin/env bash
# Records sessions of the data set. Each one runs in two containers of its own without any network: the AI service, and a lab with
# Mininet, Open vSwitch and the controller. Nothing can leave them.
#
# Usage: datalab/run.sh <session> [<session> ...]       for example: datalab/run.sh tree-calm-101 chain-calm-104
#   PARALLEL  how many sessions at the same time (default 1)
#   OUTPUT    where the sessions go (default: datasets/pilot, which Git ignores)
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
mkdir -p "${OUTPUT:=$ROOT/datasets/pilot}"; OUTPUT="$(path "$(cd "$OUTPUT" && pwd)")"
SRC="$(path "$(mktemp -d)")"; trap 'rm -rf "${SRC:?}"' EXIT
COMMIT="$(git -C "$ROOT" rev-parse HEAD)"; IS_CHANGED="$(git -C "$ROOT" status --porcelain -- '*.py' datalab telemetry | head -c 1)"; export COMMIT IS_CHANGED="${IS_CHANGED:+yes}"
mkdir "$SRC/image" "$SRC/lab"
cp "$ROOT"/{constraints.txt,requirements-dataset.txt} "$ROOT/datalab/Dockerfile" "$SRC/image/"
docker build -q -t synguard-datalab "$SRC/image" >/dev/null
docker build -q -t synguard-datalab-ai "$ROOT" >/dev/null
cp "$ROOT"/*.py "$SRC/lab/"; cp -r "$ROOT/telemetry" "$ROOT/datalab" "$SRC/lab/"; rm -rf "$SRC"/lab/*/__pycache__
export PARALLEL="${PARALLEL:-1}"

record() {
  local name="$1" ai="datalab-$1-ai" lab="datalab-$1" key
  key="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
  export CONTROLLER_API_KEY="c$key" SERVICE_API_KEY="s$key"
  docker rm -f "$lab" "$ai" >/dev/null 2>&1 || true
  docker run -d --name "$ai" --network none -e SERVICE_API_KEY -e CONTROLLER_API_KEY -e DASHBOARD_URL=http://127.0.0.1:3001 synguard-datalab-ai >/dev/null
  docker run -d --name "$lab" --privileged --network "container:$ai" -v /lib/modules:/lib/modules:ro -v "$SRC/lab:/lab:ro" -e CONTROLLER_API_KEY -e COMMIT -e IS_CHANGED -e PARALLEL \
    ${KEEP_RAW+-e KEEP_RAW} ${TELEMETRY+-e TELEMETRY} ${MITIGATION+-e MITIGATION} ${SECONDS_OF_SESSION+-e SECONDS_OF_SESSION} -e PYTHONDONTWRITEBYTECODE=1 synguard-datalab sleep infinity >/dev/null
  docker exec "$lab" sh -c 'modprobe -a openvswitch sch_htb sch_netem nf_nat xt_MASQUERADE; mkdir -p /var/run/openvswitch' >/dev/null 2>&1
  if [ "${SWITCH_SETTINGS:-on}" = off ]; then docker exec "$lab" /usr/share/openvswitch/scripts/ovs-ctl --system-id=random start
  else docker exec -e MALLOC_ARENA_MAX=1 "$lab" /usr/share/openvswitch/scripts/ovs-ctl --system-id=random start; docker exec "$lab" python switch_settings.py on; fi >/dev/null 2>&1
  local status=0
  docker exec "$lab" /usr/bin/python3 -m datalab.session "$name" "/tmp/$name" >"$SRC/$name.log" 2>&1 || status=$?
  docker exec "$lab" python -m datalab.build "/tmp/$name" >>"$SRC/$name.log" 2>&1 || status=$?
  if ((pf1)); then
    mkdir "$OUTPUT/$name"
    docker cp -q "$lab:/tmp/$name/." "$OUTPUT/$name/"
  else
    rm -rf "${OUTPUT:?}/$name"; docker cp -q "$lab:/tmp/$name" "$OUTPUT/$name"
  fi
  cp "$SRC/$name.log" "$OUTPUT/$name/session.log"
  docker rm -f "$lab" "$ai" >/dev/null
  echo "$name: $([ $status = 0 ] && tail -1 "$SRC/$name.log" || echo "FAILED, see $OUTPUT/$name/session.log")"
}

for name in "$@"; do
  free="$(df -Pk "$OUTPUT" | awk 'NR==2 {print int($4 / 1048576)}')"
  [ "$free" -ge "${LEAST_FREE_GB:-20}" ] || { echo "Only $free GB are free. Not started: $name"; continue; }
  while [ "$(jobs -rp | wc -l)" -ge "$PARALLEL" ]; do sleep 1; done
  record "$name" &
  sleep 2
done
wait
