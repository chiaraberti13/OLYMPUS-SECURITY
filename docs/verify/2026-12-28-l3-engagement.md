# L3 engagement-signed live runs — whatweb, wapiti, testssl

Three real scans, executed **live** inside the hardened scanner container, each authorized by a
**signed engagement manifest** and producing **signed evidence** a third party can verify with
the committed public key. They promote `whatweb`, `wapiti` and `testssl` from *offline-tested* to
*live-tested* in `docs/scanner-maturity.md`.

## The target

A single deliberately-vulnerable web application, [`labs/l3/target/app.py`](../../labs/l3/target/app.py),
served on a private Docker network that never routes off the machine. It refuses to start outside a
container. It discloses a fingerprintable stack (`nginx/1.18.0`, `PHP/8.1.0`, a WordPress generator
tag), reflects a parameter unescaped (XSS), and exposes an HTTPS port with a self-signed certificate.

## How it was produced

Runner: [`labs/l3/run_all.sh`](../../labs/l3/run_all.sh), which builds the target and drives
[`labs/l3/run_engagement.sh`](../../labs/l3/run_engagement.sh) for each engine, on 28 December 2026:

```bash
bash labs/l3/run_all.sh whatweb wapiti testssl
```

No private key is committed; only the evidence public key below.

## Limit: the base image

The scanner image was built from the same `docker/Dockerfile.scanners`, with the same engine
sources, pins and locks, but on **Ubuntu 24.04** instead of the pinned `python:3.12-slim`
(Debian), whose package mirror was not reachable from the build machine. The build on the real
base, and the startup of every engine in it, is checked by the `scanner-image` job in CI; this
document adds the live execution of these three engines.

## What the evidence records

| Field | whatweb | wapiti | testssl |
| --- | --- | --- | --- |
| Detected / pinned | `WhatWeb version 0.6.4` | `3.3.8` / `3.3.8` | `testssl.sh version 3.2.4` |
| Execution state | `live`, exit `0`, `partial = false` | `live`, exit `0` | `live`, exit `0` |
| Findings | 5 (tech disclosure) | 5 (reflected XSS in `q`, headers) | 15 (self-signed chain CRITICAL) |

## Three bugs these live runs found and fixed

- **whatweb** was run with `--quiet`, which silences its own fingerprint line; a live scan parsed
  to nothing. The flag is dropped.
- **testssl** cannot write JSON to a non-empty `/dev/stdout`; the report now goes to stderr, and
  the parser reads it there and tolerates a trailing human line.
- **wapiti** appends a line after its JSON report on stdout; the parser now decodes just the object.
- Separately, **nikto** ignored a non-default port in the URL and now honours it (and adds `-ssl`
  for HTTPS), and Themis refuses to overwrite existing evidence *before* a scan rather than after.

## Verify (pinned)

```python
from pathlib import Path

from olympus.engines.evidence import verify_signed

base = Path("docs/verify/2026-12-28-l3-engagement")
pub = (base / "evidence_pub.pem").read_text()
for name in ("whatweb", "wapiti", "testssl"):
    evidence = verify_signed(base / f"{name}-engagement-evidence.json", public_pem=pub)
    print(name, evidence.outcome.state, evidence.outcome.finding_count)
```
