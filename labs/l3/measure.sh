#!/usr/bin/env bash
# L3 lab — TOOLS-5 resource measurement. For each engine, build the adapter's REAL
# argv (olympus ScannerAdapter.build_argv), run the engine binary against the L3
# target inside the scanner image on the scope-only network, under a fixed
# RLIMIT_AS, and record wall time and peak resident memory (getrusage
# RUSAGE_CHILDREN). This replaces the per-engine resource ESTIMATES with measured
# values, the way nuclei was measured. One engine per container, so each peak RSS
# is isolated.
#
# Prerequisites:  docker build -f docker/Dockerfile.scanners -t olympus-scanners .
#                 the L3 network + target from run_all.sh must be up, OR this script
#                 starts its own.
# Usage:  bash labs/l3/measure.sh <AS_LIMIT_BYTES> [engine ...]
#   e.g.  bash labs/l3/measure.sh 2147483648 whatweb testssl nmap
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
IMAGE="${OLYMPUS_SCANNER_IMAGE:-olympus-scanners}"
NET="${OLYMPUS_LAB_NET:-olympus-l3-measure}"
CIDR="${OLYMPUS_LAB_CIDR:-172.29.66.0/24}"
TARGET_IP="${OLYMPUS_LAB_TARGET_IP:-172.29.66.10}"
TLS="$ROOT/.olympus/measure-tls"
OUT="$ROOT/.olympus/measure-out"
AS_LIMIT="${1:?usage: measure.sh <AS_LIMIT_BYTES> [engine ...]}"
shift || true
mkdir -p "$OUT"

mkdir -p "$TLS"
[ -f "$TLS/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TLS/key.pem" -out "$TLS/cert.pem" -days 1 -subj "/CN=measure.lab.invalid" 2>/dev/null
chmod -R a+rX "$TLS"

docker network inspect "$NET" >/dev/null 2>&1 \
  || docker network create --internal --subnet "$CIDR" "$NET" >/dev/null
if ! docker ps --format '{{.Names}}' | grep -qx olympus-measure-target; then
  docker rm -f olympus-measure-target >/dev/null 2>&1 || true
  docker run -d --name olympus-measure-target --network "$NET" --ip "$TARGET_IP" \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges=true \
    --user 65534:65534 -v "$TLS:/tls:ro" -v "$ROOT/labs/l3/target:/srv:ro" \
    python:3.12-slim python /srv/app.py >/dev/null
  sleep 2
fi

engines=("$@")
if [ "${#engines[@]}" -eq 0 ]; then
  mapfile -t engines < <(grep -oE '^\[[a-z0-9]+\]' labs/l3/expected.toml | tr -d '[]')
fi

for engine in "${engines[@]}"; do
  target="$(grep -A1 "^\[$engine\]" labs/l3/expected.toml | grep '^target' | sed 's/.*= *"//;s/".*//')"
  target="${target//\{target\}/$TARGET_IP}"
  kind="url"; [ "$engine" = "nmap" ] && kind="host" && target="$TARGET_IP"
  echo "measuring $engine (AS=$AS_LIMIT) target=$target" >&2
  docker run --rm -i \
    --network "$NET" --user 10001:10001 \
    --read-only --tmpfs /tmp:rw,mode=1777 --cap-drop ALL \
    --security-opt no-new-privileges=true \
    --entrypoint python3 \
    -e HOME=/tmp -e PYTHONPATH=/src \
    -e ENGINE="$engine" -e TARGET="$target" -e KIND="$kind" \
    -e TARGET_IP="$TARGET_IP" -e AS_LIMIT="$AS_LIMIT" \
    -v "$ROOT/src:/src:ro" \
    "$IMAGE" - <<'PY' >>"$OUT/measurements.jsonl" || true
import json, os, resource, subprocess, time

from olympus.themis.model import ScanRequest
from olympus.themis.plugins import resolve_adapter

engine = os.environ["ENGINE"]
target = os.environ["TARGET"]
kind = os.environ["KIND"]
host = os.environ["TARGET_IP"]
as_limit = int(os.environ["AS_LIMIT"])

adapter = resolve_adapter(engine)
request = ScanRequest(
    scanner=engine, target=target, target_kind=kind, authorized=True, live_enabled=True
)
argv = adapter.build_argv(host, request)

def _cap() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (as_limit, as_limit))

error = None
start = time.monotonic()
try:
    completed = subprocess.run(
        argv, capture_output=True, timeout=900, preexec_fn=_cap, cwd="/tmp"
    )
    rc = completed.returncode
except subprocess.TimeoutExpired:
    rc, error = None, "timeout"
except OSError as exc:
    rc, error = None, f"{type(exc).__name__}: {exc}"
wall = time.monotonic() - start
max_rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(json.dumps({
    "engine": engine,
    "as_limit_bytes": as_limit,
    "exit": rc,
    "error": error,
    "wall_seconds": round(wall, 1),
    "max_rss_kb": max_rss_kb,
    "binary": argv[0],
}))
PY
done
echo "wrote $OUT/measurements.jsonl" >&2
