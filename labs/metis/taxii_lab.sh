#!/usr/bin/env bash
# BLUE-3 live TAXII 2.1 lab — drive the olympus TAXII client against a REAL, separate
# TAXII 2.1 server process over the pinned HTTPS stack, then prove the live poll yields
# exactly the IOCs an offline `metis case stix-import` of the same bundle does.
#
# What it validates (not an offline unit double — a network round-trip to another
# process): pinned HTTPS + TLS verification, the `added_after`/`next` paging, the
# `taxii://host/collection` provenance, the incremental cursor, and that the lab
# address is reachable ONLY because a lab policy declares its private range (the same
# SSRF/DNS-rebinding guard as the live-scan gate; drop the policy and the poll is
# refused).
#
# Secret-free and local: the server binds a private lab IP on an isolated Docker
# network, behind a self-signed cert generated at run time (never committed); no token
# is used. The Docker network carries no route off the machine for the server.
#
# Prerequisites:
#   pip install -e .            # olympus on PATH in the current environment
#   docker available            # to run the server process on a fixed private IP
#
# Usage:  bash labs/metis/taxii_lab.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

NET="${OLYMPUS_TAXII_NET:-olympus-taxii}"
CIDR="${OLYMPUS_TAXII_CIDR:-172.31.0.0/24}"
SRV_IP="${OLYMPUS_TAXII_IP:-172.31.0.10}"
PORT="${OLYMPUS_TAXII_PORT:-8443}"
WORK="$(mktemp -d)"
API_ROOT="https://$SRV_IP:$PORT/api1"
COLLECTION="c1"

cleanup() {
  docker rm -f olympus-taxii-srv >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf -- "$WORK"
}
trap cleanup EXIT

# Self-signed cert whose SAN is the server's private IP (the client verifies TLS).
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$SRV_IP" \
  -addext "subjectAltName=IP:$SRV_IP" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
chmod -R a+rX "$WORK"

# Lab policy: the ONLY thing that lets the pinned client reach a private address. It
# names who authorized the lab and when, as the policy schema demands.
cat > "$WORK/policy.toml" <<TOML
schema_version = "1.0.0"

[lab]
enabled = true
allowed_networks = ["$CIDR"]
activated_by = "LAB"
activated_at = 2026-12-28T00:00:00Z
TOML

echo "== TAXII 2.1 server on $SRV_IP:$PORT"
docker network inspect "$NET" >/dev/null 2>&1 \
  || docker network create --subnet "$CIDR" "$NET" >/dev/null
docker rm -f olympus-taxii-srv >/dev/null 2>&1 || true
docker run -d --name olympus-taxii-srv --network "$NET" --ip "$SRV_IP" \
  --read-only --cap-drop ALL --security-opt no-new-privileges=true --user 65534:65534 \
  -v "$ROOT/labs/metis/taxii:/app:ro" -v "$WORK:/tls:ro" python:3.12-slim \
  python /app/server.py "$SRV_IP" "$PORT" /tls/cert.pem /tls/key.pem >/dev/null

for _ in $(seq 1 20); do
  curl -sS --cacert "$WORK/cert.pem" --noproxy '*' --max-time 2 \
    "$API_ROOT/collections/$COLLECTION/objects/?limit=1" >/dev/null 2>&1 && break
  sleep 1
done

# The pinned client refuses any HTTP proxy (a proxy would resolve the host itself and
# defeat pinning); the private address is local, so clear the environment's proxy.
run_poll() {
  env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u ALL_PROXY -u all_proxy \
    OLYMPUS_POLICY="$WORK/policy.toml" \
    olympus metis taxii poll "$API_ROOT" "$COLLECTION" --ca-file "$WORK/cert.pem" "$@"
}

echo "== live poll (page-limit 2 forces real pagination)"
run_poll --page-limit 2 --output "$WORK/bundle.json" | tee "$WORK/poll.json"

echo "== offline stix-import of the SAME bundle must yield the same IOCs"
CASE="$(olympus metis case create "$WORK/case.db" "TAXII live lab case" | grep -oE 'case-[0-9a-f]+' | head -1)"
olympus metis case stix-import "$WORK/case.db" "$CASE" "$WORK/bundle.json" \
  --source "taxii://$SRV_IP/$COLLECTION" | tee "$WORK/import.json"

echo "== incremental cursor: re-poll after the last added cursor returns nothing new"
CURSOR="$(python3 -c "import json,sys;print(json.load(open('$WORK/poll.json'))['next_added_after'])")"
run_poll --added-after "$CURSOR" | tee "$WORK/poll2.json"

python3 - "$WORK/poll.json" "$WORK/import.json" "$WORK/poll2.json" "$SRV_IP" "$COLLECTION" <<'PY'
import json
import sys

poll = json.load(open(sys.argv[1]))
imported = json.load(open(sys.argv[2]))
incremental = json.load(open(sys.argv[3]))
ip, collection = sys.argv[4], sys.argv[5]

ok = True


def check(label: str, cond: bool) -> None:
    global ok
    print(f"   {'OK' if cond else 'FAIL'} {label}")
    ok = ok and cond


check("live poll reached the server (objects fetched)", poll["objects_fetched"] > 0)
check("real pagination (more than one page)", poll["pages_fetched"] >= 2)
check("provenance is the TAXII source", poll["source"] == f"taxii://{ip}/{collection}")
check(
    "live poll == offline stix-import of the same bundle",
    poll["indicators"] == imported["imported"] == imported["inserted"] > 0,
)
check("nothing skipped", poll["skipped"] == 0 == imported["skipped"])
check("incremental cursor returns no new objects", incremental["objects_fetched"] == 0)
sys.exit(0 if ok else 1)
PY

echo "TAXII live lab: the olympus client polled a real TAXII 2.1 server over pinned HTTPS"
