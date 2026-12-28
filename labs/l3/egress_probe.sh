#!/usr/bin/env bash
# L3 lab — SEC-3 egress proof. Start the deliberately-vulnerable target on a
# private, --internal Docker network (one that never routes off the machine),
# then run a hardened container on that same network and PROVE, at the kernel
# and network level, that scanner egress is confined to the engagement scope:
#   * the in-scope target is reachable (a TCP connect succeeds);
#   * an off-scope public host (1.1.1.1:443) is NOT reachable;
#   * an off-scope private host, on no routed subnet, is NOT reachable;
#   * /proc/net/route carries no default route.
# The probe writes a JSON record and signs it with an Ed25519 key (olympus.core
# .signing). The record and its signature are committed with the PUBLIC key so a
# third party can verify them; the private key stays under ./.olympus and is
# never committed. Secret-free and local.
#
# Prerequisites:  docker build -f docker/Dockerfile.scanners -t olympus-scanners .
# Usage:          bash labs/l3/egress_probe.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
IMAGE="${OLYMPUS_SCANNER_IMAGE:-olympus-scanners}"
NET="${OLYMPUS_LAB_NET:-olympus-l3-egress}"
CIDR="${OLYMPUS_LAB_CIDR:-172.31.88.0/24}"
TARGET_IP="${OLYMPUS_LAB_TARGET_IP:-172.31.88.10}"
# An off-scope private address on a /24 that no route on the lab network covers.
OFFSCOPE_PRIVATE="${OLYMPUS_OFFSCOPE_PRIVATE:-10.255.254.254}"
OFFSCOPE_PUBLIC="${OLYMPUS_OFFSCOPE_PUBLIC:-1.1.1.1}"
ENG="$ROOT/.olympus/egress"
OUT="$ROOT/.olympus/egress-out"
TLS="$ROOT/.olympus/egress-tls"

# The target loads a TLS certificate at startup (it also serves HTTPS); without it
# the process exits before binding port 80. A throwaway self-signed cert suffices.
mkdir -p "$TLS"
[ -f "$TLS/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TLS/key.pem" -out "$TLS/cert.pem" -days 1 -subj "/CN=egress.lab.invalid" 2>/dev/null
chmod -R a+rX "$TLS"

mkdir -p "$ENG" "$OUT"
chmod 777 "$OUT" # the unprivileged container user must be able to write the record
[ -f "$ENG/evidence_key.pem" ] || openssl genpkey -algorithm ed25519 -out "$ENG/evidence_key.pem"
openssl pkey -in "$ENG/evidence_key.pem" -pubout -out "$ENG/evidence_pub.pem"
chmod -R a+rX "$ENG"

docker network inspect "$NET" >/dev/null 2>&1 \
  || docker network create --internal --subnet "$CIDR" "$NET" >/dev/null
docker rm -f olympus-egress-target >/dev/null 2>&1 || true
docker run -d --name olympus-egress-target --network "$NET" --ip "$TARGET_IP" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges=true \
  --user 65534:65534 -v "$TLS:/tls:ro" -v "$ROOT/labs/l3/target:/srv:ro" \
  python:3.12-slim python /srv/app.py >/dev/null
trap 'docker rm -f olympus-egress-target >/dev/null 2>&1 || true' EXIT
sleep 2

# The probe runs with the SAME hardening the live scanner uses, on the scope-only
# internal network. It never relaxes isolation; it only observes reachability.
docker run --rm -i \
  --name olympus-egress-probe \
  --network "$NET" \
  --user 10001:10001 \
  --read-only --tmpfs /tmp:rw,mode=1777 \
  --cap-drop ALL \
  --security-opt no-new-privileges=true \
  --entrypoint python3 \
  -e HOME=/tmp \
  -e TARGET_IP="$TARGET_IP" \
  -e OFFSCOPE_PRIVATE="$OFFSCOPE_PRIVATE" \
  -e OFFSCOPE_PUBLIC="$OFFSCOPE_PUBLIC" \
  -e OLYMPUS_EVIDENCE_SIGNING_KEY_FILE=/eng/evidence_key.pem \
  -v "$ENG:/eng:ro" \
  -v "$OUT:/out" \
  "$IMAGE" \
  - <<'PY'
import json
import os
import socket
from datetime import UTC, datetime
from pathlib import Path

def has_default_route(route_text: str) -> bool:
    """A default route is a /proc/net/route row with an all-zero destination."""
    for line in route_text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "00000000":
            return True
    return False

def probe(host: str, port: int, *, timeout: float = 3.0) -> dict[str, object]:
    """One TCP connect attempt. Report whether it reached the host."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"host": host, "port": port, "reached": True, "error": None}
    except OSError as exc:
        return {"host": host, "port": port, "reached": False, "error": type(exc).__name__}

target_ip = os.environ["TARGET_IP"]
route_text = Path("/proc/net/route").read_text(encoding="utf-8")
record = {
    "schema_name": "olympus.lab-egress-proof",
    "schema_version": "1.0.0",
    "captured_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "network": "scope-only --internal Docker network (no default route)",
    "has_default_route": has_default_route(route_text),
    "in_scope": probe(target_ip, 80),
    "off_scope_public": probe(os.environ["OFFSCOPE_PUBLIC"], 443),
    "off_scope_private": probe(os.environ["OFFSCOPE_PRIVATE"], 80),
}

# The proof only holds if every expectation is met; record the verdict too.
ok = (
    record["in_scope"]["reached"] is True
    and record["off_scope_public"]["reached"] is False
    and record["off_scope_private"]["reached"] is False
    and record["has_default_route"] is False
)
record["egress_confined_to_scope"] = ok

from olympus.core.signing import sign

payload = json.dumps(record, indent=2, sort_keys=True).encode("utf-8")
out = Path("/out")
(out / "egress-proof.json").write_bytes(payload)
(out / "egress-proof.json.sig").write_text(
    sign(payload, Path("/eng/evidence_key.pem").read_text(encoding="utf-8")),
    encoding="utf-8",
)
print(json.dumps(record, indent=2, sort_keys=True))
if not ok:
    raise SystemExit("egress is NOT confined to scope — proof failed")
PY

# Relax the record's read bits (written 0600 by uid 10001) so the operator can
# read and commit it, exactly as run_engagement.sh does for signed evidence.
docker run --rm --user 10001:10001 --network none --cap-drop ALL \
  --security-opt no-new-privileges=true --entrypoint chmod \
  -v "$OUT:/out" "$IMAGE" \
  a+r "/out/egress-proof.json" "/out/egress-proof.json.sig"

echo "OK egress confined to scope; record at $OUT/egress-proof.json"
