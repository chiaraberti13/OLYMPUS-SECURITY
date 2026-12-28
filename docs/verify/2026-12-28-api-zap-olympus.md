# Olympus drives OWASP ZAP as an API engine (signed live run), 2026-12-28

This is the follow-up to the [ZAP API lab](2026-12-28-api-zap.md): Olympus now
ships a first-class **API/daemon engine** for ZAP, and the command
`olympus themis api-scan zap` drove a real ZAP daemon end to end and mapped its
alerts onto the shared `Finding` contract.

## What runs it

- Subsystem: `src/olympus/themis/api_engines/` — `ApiScanEngine` (the scope-safe
  execution spine), `ZapScanEngine` (the ZAP REST conversation), a bounded
  `urllib` transport, and a registry gated on `distribution = "api"`.
- CLI: `olympus themis api-scan zap --target <url> --scope <file> --i-am-authorized`,
  with the daemon at `THEMIS_ZAP_URL` and the key in `THEMIS_ZAP_API_KEY`.
- It reuses the same security spine as the subprocess adapters: explicit
  `--i-am-authorized`, a live-enable gate (`THEMIS_ENABLE_LIVE_SCANS`), and
  **defensive scope + SSRF validation of the target before ZAP is ever asked to
  fetch it** — so the daemon can never be pointed off-scope.

## Result (committed, signed)

Against the L3 target on a scope-only `--internal` network, `olympus themis
api-scan zap` produced an `olympus.themis-result` document with `state = live`,
`real_execution = true`, ZAP `2.17.1`, and **44 findings** mapped into the
contract (8 high, 13 medium, 23 low), including reflected and DOM XSS, SQL
injection and remote OS command injection. Each finding carries the mapped
severity, confidence, `CWE-*`, redacted evidence URL and references.

The signed document is in [`2026-12-28-api-zap-olympus/`](2026-12-28-api-zap-olympus/)
and is pinned by `tests/unit/test_themis_api_engine.py`.

```bash
python3 - <<'PY'
from pathlib import Path
from olympus.core.signing import verify
d = Path("docs/verify/2026-12-28-api-zap-olympus")
data = (d / "olympus-zap-result.json").read_bytes()
sig = (d / "olympus-zap-result.json.sig").read_text()
pub = (d / "evidence_pub.pem").read_text()
assert verify(data, sig, public_pem=pub), "signature does not verify"
print("signature OK")
PY
```

## Reproduce

```bash
bash labs/api/zap_lab.sh            # stand up ZAP + the L3 target in isolation
# then, from a host on the scope-only network, with the daemon env set:
olympus themis api-scan zap --target http://<in-scope-target>/ \
  --scope <scope.json> --i-am-authorized
```

## Scope and limits

- The target is validated against the Themis scope file and the SSRF guard
  before any ZAP call; a private-range target needs an explicit `allowed_cidrs`
  entry, exactly like the subprocess adapters.
- ZAP's manifest intentionally keeps `adapter = None`: API engines are *not*
  subprocess `ScannerAdapter`s and are driven through this separate path, so the
  manifest maturity invariants are unchanged.
- The other four API engines (OpenVAS, Nessus, Burp, Acunetix) are declared but
  not implemented; `olympus themis api-scan <name>` reports that honestly instead
  of fabricating a result.
