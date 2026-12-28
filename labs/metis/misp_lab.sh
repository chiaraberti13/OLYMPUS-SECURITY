#!/usr/bin/env bash
# BLUE-3 live MISP lab — drive the olympus MISP client against a REAL, separate MISP
# REST endpoint process over the pinned HTTPS stack, then prove the live pull yields
# exactly the IOCs an offline `metis case misp-import` of the same event does.
#
# What it validates (a network round-trip to another process, not an offline double):
# pinned HTTPS + TLS verification, the mandatory `Authorization` key (fail-closed),
# the `limit`/`page` paging and the `timestamp` incremental cursor, the `misp://host`
# provenance, and that the lab address is reachable ONLY because a lab policy declares
# its private range (same SSRF/DNS-rebinding guard as the live-scan gate).
#
# Secret-free and local: the API key and the TLS certificate are generated at run time
# and never committed; the server binds a private lab IP on an isolated Docker network.
#
# Prerequisites:
#   pip install -e .            # olympus on PATH in the current environment
#   docker available            # to run the server process on a fixed private IP
#
# Usage:  bash labs/metis/misp_lab.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

NET="${OLYMPUS_MISP_NET:-olympus-misp}"
CIDR="${OLYMPUS_MISP_CIDR:-172.31.0.0/24}"
SRV_IP="${OLYMPUS_MISP_IP:-172.31.0.11}"
PORT="${OLYMPUS_MISP_PORT:-8443}"
WORK="$(mktemp -d)"
BASE_URL="https://$SRV_IP:$PORT"
KEY_ENV="OLYMPUS_LAB_MISP_KEY"

cleanup() {
  docker rm -f olympus-misp-srv >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf -- "$WORK"
}
trap cleanup EXIT

API_KEY="$(openssl rand -hex 24)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$SRV_IP" \
  -addext "subjectAltName=IP:$SRV_IP" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
chmod -R a+rX "$WORK"

cat > "$WORK/policy.toml" <<TOML
schema_version = "1.0.0"

[lab]
enabled = true
allowed_networks = ["$CIDR"]
activated_by = "LAB"
activated_at = 2026-12-28T00:00:00Z
TOML

echo "== MISP REST endpoint on $SRV_IP:$PORT"
docker network inspect "$NET" >/dev/null 2>&1 \
  || docker network create --subnet "$CIDR" "$NET" >/dev/null
docker rm -f olympus-misp-srv >/dev/null 2>&1 || true
docker run -d --name olympus-misp-srv --network "$NET" --ip "$SRV_IP" \
  --read-only --cap-drop ALL --security-opt no-new-privileges=true --user 65534:65534 \
  -v "$ROOT/labs/metis/misp:/app:ro" -v "$WORK:/tls:ro" python:3.12-slim \
  python /app/server.py "$SRV_IP" "$PORT" /tls/cert.pem /tls/key.pem "$API_KEY" >/dev/null

for _ in $(seq 1 20); do
  curl -sS --cacert "$WORK/cert.pem" --noproxy '*' --max-time 2 -o /dev/null \
    -H "Authorization: $API_KEY" -X POST -d '{}' "$BASE_URL/events/restSearch" && break
  sleep 1
done

# The pinned client refuses any HTTP proxy; the private address is local.
pull() {
  env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u ALL_PROXY -u all_proxy \
    OLYMPUS_POLICY="$WORK/policy.toml" "$KEY_ENV=$API_KEY" \
    olympus metis misp pull "$BASE_URL" --token-env "$KEY_ENV" --ca-file "$WORK/cert.pem" "$@"
}

echo "== live pull (page-limit 2 forces real pagination over 4 events)"
pull --page-limit 2 --output "$WORK/event.json" | tee "$WORK/pull.json"

echo "== offline misp-import of the SAME event must yield the same IOCs"
CASE="$(olympus metis case create "$WORK/case.db" "MISP live lab case" | grep -oE 'case-[0-9a-f]+' | head -1)"
olympus metis case misp-import "$WORK/case.db" "$CASE" "$WORK/event.json" \
  --source "misp://$SRV_IP" | tee "$WORK/import.json"

echo "== incremental cursor: re-pull after next_since returns nothing new"
CURSOR="$(python3 -c "import json;print(json.load(open('$WORK/pull.json'))['next_since'])")"
pull --since "$CURSOR" | tee "$WORK/pull2.json"

echo "== negative control: without the API key the pull is refused (fail-closed auth)"
noauth_rc=0
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u ALL_PROXY -u all_proxy \
  OLYMPUS_POLICY="$WORK/policy.toml" \
  olympus metis misp pull "$BASE_URL" --token-env "$KEY_ENV" --ca-file "$WORK/cert.pem" \
  >/dev/null 2>&1 || noauth_rc=$?

python3 - "$WORK/pull.json" "$WORK/import.json" "$WORK/pull2.json" "$SRV_IP" "$noauth_rc" <<'PY'
import json
import sys

pull = json.load(open(sys.argv[1]))
imported = json.load(open(sys.argv[2]))
incremental = json.load(open(sys.argv[3]))
ip = sys.argv[4]
noauth_rc = int(sys.argv[5])

ok = True


def check(label: str, cond: bool) -> None:
    global ok
    print(f"   {'OK' if cond else 'FAIL'} {label}")
    ok = ok and cond


check("live pull reached the server (events fetched)", pull["events_fetched"] > 0)
check("real pagination (more than one page)", pull["pages_fetched"] >= 2)
check("provenance is the MISP source", pull["source"] == f"misp://{ip}")
check(
    "live pull == offline misp-import of the same event",
    pull["indicators"] == imported["imported"] == imported["inserted"] > 0,
)
check("incremental cursor returns no new events", incremental["events_fetched"] == 0)
check("missing API key is rejected fail-closed (non-zero exit)", noauth_rc != 0)
sys.exit(0 if ok else 1)
PY

echo "MISP live lab: the olympus client pulled a real MISP REST endpoint over pinned HTTPS"
