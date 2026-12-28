#!/usr/bin/env bash
# API/daemon lab — OWASP ZAP. Olympus classifies ZAP as an API/daemon engine
# (engine.toml: distribution = "api", reached at THEMIS_ZAP_URL with
# THEMIS_ZAP_API_KEY), so it is driven over HTTP, not as a spawned binary. This
# lab stands up the ZAP daemon on a scope-only --internal Docker network with the
# deliberately-vulnerable L3 target, drives it through its REST API
# (labs/api/zap_scan.py), and writes a signed evidence record.
#
# Groundwork: Olympus does not yet ship a ZAP ScannerAdapter. The stdlib driver
# here speaks the exact contract (URL + API key) a future adapter will use, and
# proves the daemon path works end to end in isolation.
#
# ZAP image: `docker pull zaproxy/zap-stable` (Docker Hub). The daemon needs no
# internet for a lab scan; the --internal network blocks egress either way.
# Usage:  bash labs/api/zap_lab.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
ZAP_IMAGE="${OLYMPUS_ZAP_IMAGE:-zaproxy/zap-stable}"
DRIVER_IMAGE="${OLYMPUS_SCANNER_IMAGE:-olympus-scanners}"
NET="${OLYMPUS_LAB_NET:-olympus-api}"
CIDR="${OLYMPUS_LAB_CIDR:-172.27.55.0/24}"
TARGET_IP="${OLYMPUS_LAB_TARGET_IP:-172.27.55.10}"
API_KEY="${OLYMPUS_ZAP_API_KEY:-olympus-lab-key}"
TLS="$ROOT/.olympus/api-tls"
ENG="$ROOT/.olympus/api"
OUT="$ROOT/.olympus/api-out"

mkdir -p "$TLS" "$ENG" "$OUT"
chmod 777 "$OUT"
[ -f "$TLS/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TLS/key.pem" -out "$TLS/cert.pem" -days 1 -subj "/CN=api.lab.invalid" 2>/dev/null
chmod -R a+rX "$TLS"
[ -f "$ENG/evidence_key.pem" ] || openssl genpkey -algorithm ed25519 -out "$ENG/evidence_key.pem"
openssl pkey -in "$ENG/evidence_key.pem" -pubout -out "$ENG/evidence_pub.pem"
chmod -R a+rX "$ENG"

docker network inspect "$NET" >/dev/null 2>&1 \
  || docker network create --internal --subnet "$CIDR" "$NET" >/dev/null

cleanup() { docker rm -f olympus-api-target olympus-api-zap >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

docker run -d --name olympus-api-target --network "$NET" --ip "$TARGET_IP" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges=true \
  --user 65534:65534 -v "$TLS:/tls:ro" -v "$ROOT/labs/l3/target:/srv:ro" \
  python:3.12-slim python /srv/app.py >/dev/null

# ZAP daemon. api.addrs.addr(0) must be a permissive regex or ZAP refuses callers
# from other hosts on the network; -silent keeps it from phoning home for add-ons.
docker run -d --name olympus-api-zap --network "$NET" \
  "$ZAP_IMAGE" zap.sh -daemon -host 0.0.0.0 -port 8090 -silent \
  -config api.key="$API_KEY" \
  -config 'api.addrs.addr(0).name=.*' -config 'api.addrs.addr(0).regex=true' >/dev/null

echo "waiting for the ZAP API..."
ready=no
for _ in $(seq 1 40); do
  if docker run --rm -i --network "$NET" -e KEY="$API_KEY" python:3.12-slim \
      python -c 'import os,urllib.request; urllib.request.urlopen("http://olympus-api-zap:8090/JSON/core/view/version/?apikey="+os.environ["KEY"], timeout=8).read()' 2>/dev/null
  then ready=yes; break; fi
  sleep 5
done
[ "$ready" = yes ] || { echo "ZAP API did not come up" >&2; docker logs olympus-api-zap 2>&1 | tail -8; exit 1; }

# Drive ZAP over its API and sign the evidence (olympus is in the scanner image).
docker run --rm --network "$NET" \
  -e ZAP_URL="http://olympus-api-zap:8090" \
  -e ZAP_API_KEY="$API_KEY" \
  -e TARGET="http://$TARGET_IP/" \
  -e OUT=/out \
  -e HOME=/tmp -e PYTHONPATH=/src \
  -e OLYMPUS_EVIDENCE_SIGNING_KEY_FILE=/eng/evidence_key.pem \
  --entrypoint python3 \
  -v "$ROOT/src:/src:ro" \
  -v "$ROOT/labs/api/zap_scan.py:/zap_scan.py:ro" \
  -v "$ENG:/eng:ro" \
  -v "$OUT:/out" \
  "$DRIVER_IMAGE" /zap_scan.py

echo "OK ZAP API lab complete; evidence at $OUT/zap-proof.json"
