#!/usr/bin/env bash
# L3 lab — build the deliberately-vulnerable target, then run EVERY mandatory and
# web engine against it LIVE inside the hardened scanner container, each authorized
# by a signed engagement manifest and producing signed evidence (TOOLS-4.2 L3 /
# QA-3). It reads labs/l3/expected.toml: a run that ends well but misses the weakness
# that is there fails the lab, so a silent "clean" scan can never pass for a pass.
#
# Secret-free and local: the target binds to a private Docker network that never
# routes off the machine; the approver and evidence keys are generated at run time
# under ./.olympus and never committed (only the evidence PUBLIC key is kept).
#
# Prerequisites:
#   docker build -f docker/Dockerfile.scanners -t olympus-scanners .
#
# Usage:  bash labs/l3/run_all.sh [engine ...]   (default: every engine in expected.toml)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
IMAGE="${OLYMPUS_SCANNER_IMAGE:-olympus-scanners}"
NET="${OLYMPUS_LAB_NET:-olympus-l3}"
CIDR="${OLYMPUS_LAB_CIDR:-172.30.77.0/24}"
TARGET_IP="${OLYMPUS_LAB_TARGET_IP:-172.30.77.10}"
TLS="$ROOT/.olympus/l3-tls"
export OLYMPUS_LAB_NET="$NET" OLYMPUS_LAB_CIDR="$CIDR"

# A throwaway self-signed certificate for the target's HTTPS port (testssl needs TLS).
mkdir -p "$TLS"
[ -f "$TLS/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TLS/key.pem" -out "$TLS/cert.pem" -days 1 -subj "/CN=l3.lab.invalid" 2>/dev/null
chmod -R a+rX "$TLS"

docker network inspect "$NET" >/dev/null 2>&1 \
  || docker network create --internal --subnet "$CIDR" "$NET" >/dev/null
docker rm -f olympus-l3-target >/dev/null 2>&1 || true
docker run -d --name olympus-l3-target --network "$NET" --ip "$TARGET_IP" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges=true \
  --user 65534:65534 -v "$TLS:/tls:ro" -v "$ROOT/labs/l3/target:/srv:ro" \
  python:3.12-slim python /srv/app.py >/dev/null
trap 'docker rm -f olympus-l3-target >/dev/null 2>&1 || true' EXIT
sleep 2

engines=("$@")
if [ "${#engines[@]}" -eq 0 ]; then
  mapfile -t engines < <(grep -oE '^\[[a-z0-9]+\]' labs/l3/expected.toml | tr -d '[]')
fi

fail=0
for engine in "${engines[@]}"; do
  target="$(python3 - "$engine" "$TARGET_IP" <<'PY'
import sys, tomllib, pathlib
engine, ip = sys.argv[1], sys.argv[2]
spec = tomllib.loads(pathlib.Path("labs/l3/expected.toml").read_text())[engine]
print(spec["target"].replace("{target}", ip))
PY
)"
  echo "== $engine -> $target"
  docker rm -f "olympus-l3-$engine" >/dev/null 2>&1 || true
  rm -f ".olympus/out/$engine-engagement-"*
  OLYMPUS_LAB_CONTAINER="olympus-l3-$engine" bash labs/l3/run_engagement.sh "$engine" "$target" || true
  python3 - "$engine" "$TARGET_IP" <<'PY' || fail=1
import json, sys, tomllib, pathlib
engine, ip = sys.argv[1], sys.argv[2]
spec = tomllib.loads(pathlib.Path("labs/l3/expected.toml").read_text())[engine]
needle = spec["finds"].replace("{target}", ip).lower()
result = pathlib.Path(f".olympus/out/{engine}-engagement-result.json")
if not result.is_file():
    print(f"   FAIL {engine}: no result (the scan did not complete)"); sys.exit(1)
data = json.loads(result.read_text())
if data.get("state") != "live":
    print(f"   FAIL {engine}: state={data.get('state')}"); sys.exit(1)
blob = json.dumps(data["findings"]).lower()
if needle not in blob:
    print(f"   FAIL {engine}: expected text {needle!r} not in {len(data['findings'])} finding(s)")
    sys.exit(1)
print(f"   OK {engine}: {len(data['findings'])} finding(s), matched {needle!r}")
PY
done
[ "$fail" -eq 0 ] && echo "L3 lab: every engine ran live and found its weakness" || { echo "L3 lab: FAILURES above"; exit 1; }
