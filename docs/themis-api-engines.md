# Themis API/daemon engines

Most Themis engines are command-line tools: Olympus spawns a fixed argument
vector under a sandbox and parses the output (`olympus themis run`). A few
engines are not programs you run but **services you talk to over HTTP** — a
running daemon or a hosted product. In the engine manifests these carry
`distribution = "api"`: OWASP ZAP, OpenVAS, Nessus, Burp and Acunetix. Their
manifest `adapter` is always `None`, because they do not fit the subprocess
`ScannerAdapter` contract (`build_argv` / `parse`).

`src/olympus/themis/api_engines/` is the parallel execution path for them.

## Design

- **`ApiScanEngine`** (`engine.py`) is the HTTP analogue of
  `ScannerAdapter.run`. It enforces the same security spine — explicit
  authorization, a live-enable gate, defensive scope + SSRF validation of the
  target, bounded responses, and an explicit `ExecutionState` (`live` /
  `unavailable` / `failed` / `disabled` / `simulation`) — then delegates the
  engine-specific conversation to `_scan`. A concrete engine never sees an
  unvalidated target or an unauthorized request.
- **`HttpTransport`** (`ports.py`) is the only way an engine touches the network:
  a single bounded GET. Tests inject an in-memory double; the CLI injects the
  `urllib` transport (`transport.py`). A connection-level failure maps to
  `unavailable`; findings are never fabricated.
- **`ApiEngineRequest`** (`ports.py`) is a frozen, validated request. `base_url`
  and `api_key` address the *daemon* (trusted infrastructure); `target` is the
  authorized asset, validated against the scope tuples inside the engine.
- **`registry.py`** maps an engine name to its implementation and refuses to
  build one unless its manifest says `distribution = "api"`, so this path can
  never drive a subprocess engine. A declared-but-unimplemented product fails
  with a clear error.

Alerts are mapped onto the shared `Finding` contract: risk → `Severity`,
confidence → `Confidence`, `cweid` → `CWE-*`, with a redacted evidence URL,
references and remediation. The result serialises to the same
`olympus.themis-result` document as a subprocess run.

## ZAP

OWASP ZAP is the first implemented API engine (`ZapScanEngine`). It spiders the
target, drains the passive-scan queue, optionally runs a bounded active scan,
then reads the alerts — all over the [ZAP REST API](https://www.zaproxy.org/docs/api/).

```bash
# ZAP daemon reachable at THEMIS_ZAP_URL with the key in THEMIS_ZAP_API_KEY
export THEMIS_ZAP_URL=http://zap:8090
export THEMIS_ZAP_API_KEY=...            # never passed as a flag
export THEMIS_ENABLE_LIVE_SCANS=true

olympus themis api-scan zap \
  --target http://target.in.scope/ \
  --scope engagement-scope.json \
  --i-am-authorized
```

- `--simulate` produces clearly-labelled illustrative output and contacts no
  daemon. `--no-active` runs the spider and passive rules only (no attack
  payloads). `--list` prints the implemented API engines.
- The API key is read only from the environment, never a flag, so it never lands
  in shell history or the process list.

A reproducible lab (`labs/api/zap_lab.sh`) stands ZAP and a deliberately
vulnerable target up on a scope-only `--internal` network. See the signed
evidence in [`verify/2026-12-28-api-zap-olympus.md`](verify/2026-12-28-api-zap-olympus.md).

## Not yet implemented

OpenVAS, Nessus, Burp and Acunetix are declared `api` in their manifests but have
no engine implementation yet; `olympus themis api-scan <name>` reports that
rather than fabricating a result. OpenVAS needs a multi-GB feed sync; the other
three need a commercial licence or token.
