# TOOLS-4.2 L3 — `httpx` and `nuclei` live-tested, engagement-signed evidence

Two real scans, executed **live** inside the hardened scanner container, each authorized by a
**signed engagement manifest** and producing **signed evidence** that a third party can verify
with the committed public key.

## How it was produced

Runner: [`labs/l3/run_engagement.sh`](../../labs/l3/run_engagement.sh), on 27 December 2026,
against a plain Python web server with one page, started for this test on an isolated Docker
network:

```bash
bash labs/l3/run_engagement.sh httpx http://172.18.0.2:8080
```

```bash
bash labs/l3/run_engagement.sh nuclei http://172.18.0.2:8080
```

No private key is committed.

## Limit: the base image

The scanner image was built from the same `docker/Dockerfile.scanners`, with the same engine
sources, pins and locks, but on **Ubuntu 24.04** instead of the pinned `python:3.12-slim`
(Debian), whose package mirror was not reachable from the build machine. `wpscan` was not part
of that image. The build on the real base, and the startup of every engine in it, is checked
by the `scanner-image` job in CI; this document adds the live execution of these two engines.

## What the evidence records

| Field | httpx | nuclei |
| --- | --- | --- |
| Detected / pinned | `Current Version: v1.13.1` / `v1.13.1` | `Nuclei Engine Version: v3.11.1` / `v3.11.1` |
| Execution state | `live`, exit `0`, `partial = false` | `live`, exit `0`, `partial = false` |
| Target / kind | `http://172.18.0.2:8080` / `url` | `http://172.18.0.2:8080` / `url` |
| Authorization | signed manifest `62aa8c48241b…` | signed manifest `a0deb4a826b1…` |
| Findings | 4 | 12 |
| Duration | 0.7 s | 159 s, full pinned template set |

## Two defects found by these scans

- The signed manifest compared a whole URL with its host names, so every engine that takes a
  URL was refused. Fixed before these runs.
- The evidence recorded a piece of the httpx logo, and a nuclei warning, as the engine
  version. Fixed before these runs.

## Verify (pinned)

```python
from pathlib import Path

from olympus.engines.evidence import verify_signed

base = Path("docs/verify/2026-12-27-httpx-nuclei-l3-engagement")
for name in ("httpx", "nuclei"):
    evidence = verify_signed(
        base / f"{name}-engagement-evidence.json",
        public_pem=(base / "evidence_pub.pem").read_text(),
    )
    assert evidence.outcome.state == "live"
```
