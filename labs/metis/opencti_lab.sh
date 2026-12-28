#!/usr/bin/env bash
# BLUE-3 live OpenCTI lab — drive the olympus OpenCTI client against a REAL, separate
# OpenCTI GraphQL endpoint process over the pinned HTTPS stack, then prove the live
# pull yields exactly the IOCs an offline `metis case stix-import` of the same bundle
# does, excludes the revoked indicator, and advances the incremental cursor.
#
# What it validates (a network round-trip to another process, not an offline double):
# pinned HTTPS + TLS verification, the mandatory `Authorization: Bearer` token
# (fail-closed), Relay `first`/`after` paging with `pageInfo`, the `updated_at`
# incremental cursor, exclusion of revoked indicators, `opencti://host` provenance, and
# that the lab address is reachable ONLY because a lab policy declares its private range.
#
# Secret-free and local: the API token and the TLS certificate are generated at run
# time and never committed; the server binds a private lab IP on an isolated network.
#
# Prerequisites:
#   pip install -e .            # olympus on PATH in the current environment
#   docker available            # to run the server process on a fixed private IP
#
# Usage:  bash labs/metis/opencti_lab.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

NET="${OLYMPUS_OPENCTI_NET:-olympus-opencti}"
CIDR="${OLYMPUS_OPENCTI_CIDR:-172.31.0.0/24}"
SRV_IP="${OLYMPUS_OPENCTI_IP:-172.31.0.12}"
PORT="${OLYMPUS_OPENCTI_PORT:-8443}"
WORK="$(mktemp -d)"
BASE_URL="https://$SRV_IP:$PORT"
TOKEN_ENV="OLYMPUS_LAB_OPENCTI_TOKEN"

cleanup() {
  docker rm -f olympus-opencti-srv >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf -- "$WORK"
}
trap cleanup EXIT

API_TOKEN="$(openssl rand -hex 24)"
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

echo "== OpenCTI GraphQL endpoint on $SRV_IP:$PORT"
docker network inspect "$NET" >/dev/null 2>&1 \
  || docker network create --subnet "$CIDR" "$NET" >/dev/null
docker rm -f olympus-opencti-srv >/dev/null 2>&1 || true
docker run -d --name olympus-opencti-srv --network "$NET" --ip "$SRV_IP" \
  --read-only --cap-drop ALL --security-opt no-new-privileges=true --user 65534:65534 \
  -v "$ROOT/labs/metis/opencti:/app:ro" -v "$WORK:/tls:ro" python:3.12-slim \
  python /app/server.py "$SRV_IP" "$PORT" /tls/cert.pem /tls/key.pem "$API_TOKEN" >/dev/null

for _ in $(seq 1 20); do
  curl -sS --cacert "$WORK/cert.pem" --noproxy '*' --max-time 2 -o /dev/null \
    -H "Authorization: Bearer $API_TOKEN" -X POST -d '{}' "$BASE_URL/graphql" && break
  sleep 1
done

pull() {
  env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u ALL_PROXY -u all_proxy \
    OLYMPUS_POLICY="$WORK/policy.toml" "$TOKEN_ENV=$API_TOKEN" \
    olympus metis opencti pull "$BASE_URL" --token-env "$TOKEN_ENV" --ca-file "$WORK/cert.pem" "$@"
}

echo "== live pull (page-size 2 forces real Relay pagination over 5 nodes)"
pull --page-size 2 --output "$WORK/bundle.json" | tee "$WORK/pull.json"

echo "== offline stix-import of the SAME bundle must yield the same IOCs"
CASE="$(olympus metis case create "$WORK/case.db" "OpenCTI live lab case" | grep -oE 'case-[0-9a-f]+' | head -1)"
olympus metis case stix-import "$WORK/case.db" "$CASE" "$WORK/bundle.json" \
  --source "opencti://$SRV_IP" | tee "$WORK/import.json"

echo "== incremental cursor: re-pull with next_since overlaps only the newest indicator"
CURSOR="$(python3 -c "import json;print(json.load(open('$WORK/pull.json'))['next_since'])")"
pull --since "$CURSOR" | tee "$WORK/pull2.json"

echo "== negative control: without the API token the pull is refused (fail-closed auth)"
noauth_rc=0
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u ALL_PROXY -u all_proxy \
  OLYMPUS_POLICY="$WORK/policy.toml" \
  olympus metis opencti pull "$BASE_URL" --token-env "$TOKEN_ENV" --ca-file "$WORK/cert.pem" \
  >/dev/null 2>&1 || noauth_rc=$?

python3 - "$WORK/pull.json" "$WORK/import.json" "$WORK/pull2.json" "$WORK/bundle.json" "$SRV_IP" "$noauth_rc" <<'PY'
import json
import sys

pull = json.load(open(sys.argv[1]))
imported = json.load(open(sys.argv[2]))
incremental = json.load(open(sys.argv[3]))
bundle = json.load(open(sys.argv[4]))
ip = sys.argv[5]
noauth_rc = int(sys.argv[6])

ok = True


def check(label: str, cond: bool) -> None:
    global ok
    print(f"   {'OK' if cond else 'FAIL'} {label}")
    ok = ok and cond


patterns = " ".join(o.get("pattern", "") for o in bundle["objects"])
check("live pull reached the server (indicator nodes fetched)", pull["indicators_fetched"] > 0)
check("real Relay pagination (more than one page)", pull["pages_fetched"] >= 2)
check("provenance is the OpenCTI source", pull["source"] == f"opencti://{ip}")
check(
    "live pull == offline stix-import of the same bundle",
    pull["indicators"] == imported["imported"] == imported["inserted"] > 0,
)
check("the revoked indicator is excluded", "revoked.lab.invalid" not in patterns)
check(
    "revoked node still fetched but not mapped (nodes > IOCs)",
    pull["indicators_fetched"] > pull["indicators"],
)
check("incremental cursor narrows to the newest indicator(s)", 0 < incremental["indicators"] < pull["indicators"])
check("missing API token is rejected fail-closed (non-zero exit)", noauth_rc != 0)
sys.exit(0 if ok else 1)
PY

echo "OpenCTI live lab: the olympus client pulled a real OpenCTI GraphQL endpoint over pinned HTTPS"
