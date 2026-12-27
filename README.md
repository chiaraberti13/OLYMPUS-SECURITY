
<p align="center">
  <img src="assets/banner.svg" alt="Olympus-security" width="100%">
</p>

<p align="center"><a href="README.md">🇬🇧 English</a> · <a href="README.it.md">🇮🇹 Italiano</a></p>

<p align="center">
  <img src="https://img.shields.io/badge/status-active-F2C94C?style=flat-square" alt="Project status: active">
  <img src="https://img.shields.io/badge/category-CYBERSECURITY-22D3EE?style=flat-square" alt="CYBERSECURITY">
  <img src="https://img.shields.io/badge/stack-Python%203.11%2B-8B949E?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/languages-EN%20%7C%20IT-8B5CF6?style=flat-square" alt="English and Italian">
  <img src="https://img.shields.io/badge/licence-GPL--3.0-2EA043?style=flat-square" alt="GPL-3.0 + third-party licences">
</p>

> One scope-safe CLI for security assessment, detection, evidence collection and reporting.

<p align="center"><a href="https://olympus-security-phi.vercel.app"><strong>Live demo</strong></a> · <a href="SECURITY.md">Security</a> · <a href="LICENSE">Primary licence</a> · <a href="THIRD_PARTY_NOTICES.md">Third-party licences</a></p>

---

## Quick Navigation

- [Architecture Diagram](#-architecture-diagram)
- **[What is Olympus?](#what-is-olympus)** — what it does, and who it's for.
- **[Modules](#-modules)** — every tool, what it does, and its entry point.
- **[Installation](#-installation)** — one command, Python 3.11+.
- **[Quick start](#-quick-start)** — a verified recon → assessment → report path.
- **[Configuration](#-configuration)** — scope files, config, and secrets.
- **[Project structure](#-project-structure)** — how the repository is laid out.
- **[Development](#-development)** — the `make check` quality gates and CI status.
- **[Security model](#-security-model)** — scope, authorization, SSRF, audit.
- **[Migration](#-migration--specialist-engines)** — native Argus, Themis and specialist engines.
- **[Licences](#-licence-scope)** — GPL-3.0 native code plus preserved third-party licences.
- **[Legal & ethical use](#-legal--ethical-use)** — authorized-only, in practice.

---

## What is Olympus?

Olympus is an offensive-and-defensive security platform driven through a single
binary. Instead of a drawer of unrelated scripts, every capability is a
sub-command of one CLI and speaks the **same data contract** — the same
`Asset`, `Finding`, `Event`, `Evidence`, `Alert` and `Incident` produced by one
module can be consumed by any other without translation.

Two design rules run through the whole project:

- **Offline-first, injected I/O.** Domain logic never talks to the network
  directly; it depends on small typed ports (HTTP client, DNS resolver, tool
  runner) so tests are deterministic and offline, and production wires in the
  real transport.
- **Scope-safe by construction.** Every command that touches a live target
  checks it against an explicit authorized scope first, blocks out-of-scope
  targets, and writes an audit record — never a silent drop.

```console
$ olympus --help
$ olympus argus dns --domain example.com --scope scope.json
$ olympus athena run plan.json --storage ./.athena
```

## 🗺️ Architecture Diagram

```mermaid
flowchart TD
    accTitle: Architecture of OLYMPUS-SECURITY
    accDescr: The keyboard interface calls the Python CLI. Its modules handle assessment records, detection and reporting. Themis also exposes a web console and stores job state in SQLite.
    tui["Keyboard interface · olympus ui"] --> cli["Olympus CLI"]
    cli --> athena["Athena · assessment management"]
    cli --> modules["Specialist modules"]
    cli --> themis["Themis · job management"]
    modules --> detect["Apollo · detection"]
    modules --> evidence["Minerva · evidence custody"]
    modules --> reports["Vulcan · analysis and reporting"]
    web["Themis web console"] --> api["Themis API"]
    api --> db["Themis job database · SQLite"]
    themis --> db

    classDef core fill:#23313a,stroke:#7193a7,color:#f4f7f8;
    classDef output fill:#2b3035,stroke:#8b959e,color:#f4f7f8;
    class athena,modules,themis,api core;
    class detect,evidence,reports,db output;
```

The keyboard interface calls the Python CLI. Its modules handle assessment records, detection and reporting. Themis also exposes a web console and stores job state in SQLite.

## 🧰 Modules

| Module | Entry point | What it does |
| --- | --- | --- |
| **Argus** | `olympus argus` | OSINT & passive recon: DNS, WHOIS/RDAP, web headers, IP, phone, email, MAC, accounts, CDN fronting, investigation graphs, attack-surface diff (hostnames + IPs). |
| **Athena** | `olympus athena` | Assessment **orchestration & lifecycle**: validated plans, bounded job execution, durable SQLite storage, audit trail, reporting. |
| **Helios** | `olympus helios` | Scoped surface scanning and finding export. |
| **Artemis** | `olympus artemis` | Web application probing (fingerprint, content, XSS) within scope. |
| **Proteus** | `olympus proteus` | Social-engineering campaign modelling (authorized, simulated). |
| **Hermes** | `olympus hermes` | Secret & sensitive-data scanning with SARIF output. |
| **Apollo** | `olympus apollo` | Detection rules engine (red/blue) over normalized events. |
| **Minerva** | `olympus minerva` | Incident triage and chain-of-custody records. |
| **Vulcan** | `olympus vulcan` | Aggregation, deduplication, ranking, scan diff (new/resolved/persistent), severity trend and report rendering. |
| **Metis** | `olympus metis` | Deterministic capability routing, engagement plans, CTI cases, IOC correlation and operational reports. |
| **Nemesis** | `olympus nemesis` | Offline audit of weak, default and reused credentials; secrets stay masked and no network is used. |
| **Engagements** | `olympus engagement` | Engagement register, signed authorization manifests and revocation. |
| **Engines** | `olympus engines` | External engine pins, presence, preflight and signed-evidence verification. |
| **core** | `olympus core` | Shared data-contract utilities (`export-schemas`, versioned migration manifest). |
| **Themis** | `olympus themis` | Scope-gated scanner orchestration, capability readiness and maturity, durable SQLite jobs, cancellation, audit and explicit execution states. Native for 16 of 24 catalogued engines; API, Web, migrations and workers require no vendor tree. |
| **Unified TUI** | `olympus ui` | Keyboard-first interface over every real Olympus command, with guided typed forms (locally validated before run), streamed output and process cancellation. |

Minerva custody 3.x binds every new acquisition to its evidence digest, tool
version, policy/scope digests, redacted command template and coverage outcome;
see [the custody guide](docs/minerva.md).
Sensitive evidence can be stored as an authenticated encrypted package with
`olympus minerva protect` and recovered with `olympus minerva restore`; the
runtime key is supplied through `OLYMPUS_EVIDENCE_ENCRYPTION_KEY`, never argv.

> [!TIP]
> Run any module with `--help` to see its commands, or
> `olympus <module> <command> --help` for a command's options.

## 🚀 Installation

Olympus requires **Python 3.11+**.

```bash
git clone https://github.com/chiaraberti13/olympus-security
cd olympus-security
python -m pip install -e ".[dev]"      # or: make install
olympus --version
olympus ui
```

## 🎯 Quick start

Every network-active command needs a scope file naming the domains you are
authorized to touch:

```bash
olympus scope init argus --allow example.com --output scope.json
olympus scope validate scope.json
```

Passive recon with Argus (writes a `core.Asset`/`core.Finding` bundle):

```bash
olympus argus dns   --domain example.com --scope scope.json
olympus argus whois --domain example.com --scope scope.json
olympus argus web   --url https://example.com --scope scope.json --output web.json
```

Orchestrate a whole assessment with Athena, then read the results:

```bash
olympus athena plan validate examples/input/athena-plan.json
olympus athena run examples/input/athena-plan.json --storage ./.athena --report
olympus athena status <ASSESSMENT_ID> --storage ./.athena
```

Or start from a named profile — `light` (passive) or `deep` (adds active
scanning) — which generates a validated plan for an authorized target
(see [`docs/professional-platform.md`](docs/professional-platform.md)):

```bash
olympus athena profiles
olympus athena plan from-profile light \
  --engagement ENG-1 --approval APPROVAL-REF \
  --target domain:example.com --allowed-domain example.com --confirm \
  --output plan.json
```

Athena uses the same canonical exit codes as every other module, so it scripts
cleanly in CI:

| Code | Meaning |
| --- | --- |
| `0` | Clean: full coverage, nothing to report. |
| `1` | Findings the caller may want to act on. |
| `2` | Usage or input error (bad flag, unreadable or invalid file, malformed scope). |
| `3` | Blocked: the target is outside the authorized scope, and it was logged. |
| `4` | Refused: an authorization or consent flag was required but not given. |
| `5` | Partial: coverage was lost, so any findings are **not** exhaustive. |
| `6` | Failed: nothing completed, so the result carries no information. |
| `7` | Cancelled on request before finishing. |
| `8` | Engine missing: a mandatory external engine is absent, so nothing ran (no network was touched). |

Codes `5` and `6` exist so a caller can tell "we looked everywhere and found
nothing" from "we could not look". A run that produced findings *and* lost
coverage exits `5`, not `1`: the findings are still printed, but the run must
not be read as exhaustive. A partial run is never reported as a clean one; see
[run status and coverage](docs/run-status.md).

### Platforms actually tested

Honesty over breadth — `requires-python = ">=3.11"` states what installs, not
what is verified:

| | Verified by the test suite | Not verified |
| --- | --- | --- |
| **OS** | Ubuntu portable suite plus dedicated POSIX sandbox suite; macOS and Windows portable CLI smoke | Linux-only sandbox guarantees on macOS/Windows |
| **Python** | portable suite on 3.11–3.14; POSIX sandbox suite on 3.11 | future Python releases; POSIX sandbox on 3.12–3.14 |

Olympus is developed and exercised on Linux. The core and CLI are written to be
portable, and the sandbox layer (`olympus.themis.sandbox`) is POSIX-specific by
design — user drop and `setrlimit` have no Windows equivalent. Its real-kernel
tests are isolated under `tests/platform/posix/`, use strict registered markers
and run in a dedicated Ubuntu test job (`make test-posix`; in CI when a workflow
is configured). Widening this matrix further is tracked in
[`docs/ROADMAP.md`](docs/ROADMAP.md) as `DEV-C`.

## ⚙️ Configuration

- **Scope files** (JSON) authorize targets per engagement:
  `{"engagement": "...", "allowed_domains": [...], "excluded_domains": [...]}`.
  Each module has its own keys: `olympus scope list` shows them with a working
  example, `olympus scope init` writes the file and `olympus scope validate`
  checks it. An exclusion always wins over a permission.
- **`olympus.toml`** (optional) sets shared HTTP defaults and redaction-first
  observability (`none`, authenticated Prometheus, or OTLP); resolution order is
  `OLYMPUS_CONFIG` → `./olympus.toml` → `~/.olympus.toml`.
- **`olympus.policy.toml`** (optional) makes the execution bounds editable per
  engagement — timeout, deadline, concurrency, retries, backoff, interval,
  jitter — plus named profiles and an opt-in `lab` allowlist for private ranges
  you declare you own. Resolution order is `OLYMPUS_POLICY` →
  `./olympus.policy.toml` → `~/.olympus/policy.toml`. A policy may only *lower*
  a compiled-in ceiling; a file that exceeds one is rejected, never clamped.
  Inspect it with `olympus policy show|validate|diff|edit` — see
  [`docs/policy.md`](docs/policy.md).
- **Secrets** are read only from environment variables (e.g.
  `OLYMPUS_NUMVERIFY_KEY`) and are **never** logged, exported, or placed in
  reports.

See [`docs/configuration.md`](docs/configuration.md) for precedence and
validation, and [`docs/observability.md`](docs/observability.md) for bounded
metrics, authenticated scraping and trace correlation.

## 🗂️ Project structure

```text
src/olympus/
├── cli.py            # unified `olympus` entry point
├── tui/              # unified keyboard-first terminal interface
├── core/             # shared contract: models, enums, http, config, policy, ids
├── argus/            # OSINT & passive recon (incl. Argus integration)
├── athena/           # assessment orchestration (VAP integration)
│   ├── domain/       # immutable plans, jobs, state machines, audit
│   ├── application/  # coordinator, registry, planning use cases
│   ├── adapters/     # sqlite, audit, reporting, and tool adapters
│   └── cli.py
├── helios/ artemis/ proteus/ hermes/ apollo/ minerva/ vulcan/
docs/                 # architecture (ADRs), parity manifests, reference
examples/             # scope files, plans, sample inputs/outputs
tests/                # offline, deterministic unit & contract tests
```

See the [terminal interface guide](docs/tui.md) for navigation, execution and
security behaviour.

## 🧪 Development

Ruff, strict type checking, portable pytest, POSIX sandbox tests and a first-party
branch-coverage floor are the blocking quality gates, chained by `make check`.
Functional readiness additionally requires real execution evidence; green gates
alone are not called parity.

> **Continuous integration.** `.github/workflows/ci.yml` and `codeql.yml` run on
> every push to `main`. During the current development phase `main` has no branch
> protection, so the checks report but do not block: read the
> [run for the exact commit](https://github.com/chiaraberti13/OLYMPUS-SECURITY/actions/workflows/ci.yml?query=branch%3Amain)
> before relying on it.
> Run `make check` locally as well; `make audit` and `make secrets-scan` are
> separate supply-chain gates.

```bash
make lint      # Ruff
make test      # pytest on the current host
make test-coverage # pytest + branch coverage gate
make type      # strict mypy gate over first-party code
make check     # run the complete local quality suite (the authoritative gate)
```

Generate a CycloneDX SBOM of the installed runtime — no external tool needed:

```bash
olympus core sbom --reproducible          # byte-stable CycloneDX 1.5 on stdout
olympus core sbom -o sbom.json --extra themis
olympus core lock -o constraints.txt      # pip --require-hashes constraints (real PyPI hashes)
```

See [`docs/architecture/`](docs/architecture) for the accepted design decisions,
[`docs/contracts.md`](docs/contracts.md) for the versioned wire/storage compatibility rules,
[`docs/execution-policy.md`](docs/execution-policy.md) for shared authorization and runtime bounds,
[`docs/observability.md`](docs/observability.md) for redacted metrics and trace correlation,
[`docs/threat-model.md`](docs/threat-model.md) for the threat model and security architecture,
[`docs/sbom.md`](docs/sbom.md) for the native SBOM generator,
[`docs/parity/`](docs/parity) for the upstream capability manifests, and
[`docs/professional-platform.md`](docs/professional-platform.md) for the
professional control-plane migration.

## 🔐 Security model

- **Scope enforcement** precedes any live lookup; blocked targets are audited.
- **Explicit authorization** (`--i-am-authorized`) gates privacy-sensitive
  OSINT (e.g. phone/email enrichment about a real person).
- **SSRF guard**: Athena adapters reject targets resolving to non-global IP
  literals and re-validate scope before every request.
- **Bounded execution**: shared HTTP timeouts/retries/rate limits, and Athena
  concurrency, per-job timeouts and overall deadlines with safe maxima.
- **Redacted audit trail**: append-only events with allowlisted metadata only —
  never credentials, bodies, or raw findings.

See [`docs/threat-model.md`](docs/threat-model.md) for the full threat model,
the control behind each threat, and an honest list of what is not yet covered.

## 🔁 Migration & specialist engines

The standalone **Argus** migration is complete. Its maintained implementation is
`src/olympus/argus/`, exposed only as `olympus argus`; the duplicated
`vendor/argus` source and the `argus-native` passthrough have been removed.

Themis now runs its API, Web UI (`serve`/`web`), schema migrations and continuous
workers from the installed native wheel. Scope, authorization, adapters, durable
SQLite jobs, cancellation and redacted audit share one implementation, without
Redis/Celery or runtime imports from `vendor/`. The archived VAP source has been
physically removed after every route and data boundary received an explicit,
contract-tested retirement decision (`SEC-A`), and
reviewed terminal history has a non-executable import path. API/Web processes
sharing the same job database now enforce one crash-recoverable concurrency
limit, and workers sharing the database enforce one atomic running-job cap.
Advanced Web milestones remain roadmap work. See the bilingual
[native runtime guide](docs/themis-runtime.md) for configuration and rollback.

**How much of the catalogue actually executes.** The 24-scanner registry is a
catalogue, not an implementation claim. Today:

| Maturity | Count | Meaning |
| --- | --- | --- |
| `catalog-only` | 8 | Registry entry only; nothing executes. |
| `adapter-ready` | 1 | Adapter registered, parser unproven (`wpscan`). |
| `offline-tested` | 3 | Parser proven against recorded output (`testssl`, `whatweb`, `wapiti`). |
| `live-tested` | 12 | Run end to end against a real engine (`nmap`, `nikto`, `sqlmap`, `wafw00f`, `httpx`, `nuclei`, `katana`, `dalfox`, `dirsearch`, `commix`, `arjun`, `xsstrike`). |
| **`production-ready`** | **0** | Live-tested **and** the full Definition of Done met. |

No adapter is `production-ready` yet: the Definition of Done — per-adapter
evidence manifest with digests, SBOM, vulnerability scan and documented version
compatibility — is not met for any engine. `olympus themis capabilities` reports
this per engine, and a gate can enforce it with
`olympus themis capabilities --min-maturity live-tested --count 12`. The
declarations are cross-checked against the repository on every test run, so the
table cannot quietly drift; see [`docs/scanner-maturity.md`](docs/scanner-maturity.md).

> [!IMPORTANT]
> Themis scopes use their own contract, so the Argus `scope.json` of the quick start
> is rejected here. Create one with the hosts you are authorized to scan:
>
> ```bash
> olympus scope init themis --allow example.com --output themis-scope.json
> olympus themis run nmap --target example.com --scope themis-scope.json --simulate
> ```

Specialist scanner engines are **integrated and governed, not copied**. Olympus
detects their installed versions, validates configuration, executes them within
an authorized scope, normalizes their output and records evidence. Their own
licences and installation channels remain authoritative.

```bash
olympus argus --help                       # native OSINT/recon surface
olympus argus doctor                       # dependency/config readiness

olympus themis capabilities                 # ready state here + project maturity
olympus themis doctor --scanner nuclei      # one engine: binary/version, adapter, maturity
olympus themis doctor --scanner all         # the same, for every catalogued engine
olympus themis matrix                       # classification matrix, generated from the registry
olympus themis matrix --check               # drift gate: fail if docs/scanner-matrix.md drifted
olympus themis jobs init                    # durable local job store
olympus themis jobs submit nmap --target example.com --scope themis-scope.json \
  --signed-manifest signed-manifest.json --manifest-public-key approver-public.pem \
  --engagement-storage .olympus/engagements --i-am-authorized
olympus themis jobs work                    # process one queued job
OLYMPUS_THEMIS_API_KEY='<32+ random chars>' olympus themis api --scope-directory .olympus/scopes
olympus themis scanners                     # specialist-engine catalogue
olympus themis migrate                       # apply native job-store migrations
olympus themis serve --host 127.0.0.1 --port 8000   # serve the native Web UI
```

CLI job submission always requires a signed authorization manifest, a pinned
approver key and the shared revocation store. To enforce the same gate on every
API or Web submission, pin the approver key server-side and use that store:
`olympus themis api --engagement-storage .olympus/engagements
--manifest-public-key approver-ed25519-public.pem` or replace `api` with `web`.

### Running the native control plane

```bash
pip install -e ".[themis]"
olympus themis migrate --database .olympus/themis-jobs.sqlite3
# Configure the API credential/identity register and registered scopes first:
# The shared key defaults to capabilities:read only.
olympus themis api --scope-directory .olympus/scopes
olympus themis serve --scope-directory .olympus/scopes \
  --ssl-certfile cert.pem --ssl-keyfile key.pem \
  --engagement-storage .olympus/engagements \
  --manifest-public-key approver-ed25519-public.pem \
  --findings-directory .olympus/findings --findings-storage .olympus/finding-transitions.sqlite3
olympus themis workers --database .olympus/themis-jobs.sqlite3 --max-concurrent-jobs 1
```

Every live worker must use the same revocation store and pinned approver key:
`olympus themis workers --engagement-storage .olympus/engagements
--manifest-public-key approver-ed25519-public.pem`. A job carrying a manifest
digest is denied if the worker cannot reload and revalidate that exact signed
document immediately before scanner execution. An unsigned queued job is also
denied before the scanner application whenever live execution is enabled.

All worker processes sharing the database enforce the same running-job cap
atomically. The secure default is one; set the same `--max-concurrent-jobs`
(1–4096) on every replica when parallel execution is explicitly intended.

`serve` and `web` are identical. Browser sessions use HTTPS. Every queued job
still needs explicit authorization and scope; live scans default to disabled.
`workers --once` preserves canonical job exit codes, while the continuous worker
continues after individual failures and handles SIGINT/SIGTERM cooperatively.

The browser control plane also covers the **analysis end** of the cycle: with
`--findings-directory` it lists, filters and ranks findings by risk, and with
`--findings-storage` an operator can triage a finding through its lifecycle
(confirm, accept-with-reason, close, re-open) from the browser, with an
append-only audit trail — the same workflow, view and evidence browser the CLI
exposes (`olympus vulcan findings`). The filtered view also exports a Vulcan
report (Markdown/HTML/JSON) with one click, reusing the same renderer as the CLI
(`WEB-I` slice 1), and a **Scan diff** page (and `olympus vulcan diff`) compares a
baseline run against the current findings — new / resolved / persistent — to
evidence remediation (`WEB-I` slice 2), and `olympus vulcan trend` plots the
finding-severity trajectory across a series of runs (`WEB-I` slice 3a). The
browser also exposes the **Apollo** detection workbench (`--apollo-rules`), a
**Minerva** custody-ledger verification workbench (`/minerva`): paste an
`olympus.custody` ledger and its hash chain is verified offline by the same
engine as `olympus minerva verify`, with the typed API at
`POST /api/v1/minerva/verify-ledger`; the **Metis** CTI extraction workbench
(`/metis`, `POST /api/v1/metis/extract`) that normalizes IOCs from free text, a
STIX 2.1 bundle or a MISP event offline; the **Athena** assessment planner
(`/athena`, `POST /api/v1/athena/plan`) that builds a validated, signable
`olympus.athena.plan` from a scan profile using the same engine as
`olympus athena plan from-profile` — deterministic and offline, producing a plan
document, never executing a scan; the **Argus** Certificate Transparency workbench
(`/argus`, `POST /api/v1/argus/ct-subdomains`) that extracts in-domain subdomains
from a pasted crt.sh JSON export offline; and the **Artemis** response-fingerprint
workbench (`/artemis`, `POST /api/v1/artemis/fingerprint`) that passively matches a
captured HTTP response against the curated technology signatures. See
the [Web user guide](docs/web-guide.md) and the [technical reference](docs/web.md).

The web and terminal interfaces are available in English and Italian: use the button in
the web header, or `olympus ui --language it`.

For multi-user deployments the API also accepts offline-verified OIDC bearer
tokens with a pinned issuer, audience and local JWKS (`--oidc-issuer`,
`--oidc-audience`, `--oidc-jwks`). The verified subject still uses the local
identity register for route scopes, expiry, rate limits and immediate
revocation; no discovery or remote key fetch occurs.

After preparing scopes, scoped identities and TLS files as described in
[`docs/themis-runtime.md`](docs/themis-runtime.md):

```bash
docker compose up --build
docker compose -f docker-compose.yml -f docker-compose.scanners.yml up --build
docker compose down
```

| Aspect | Native deployment |
| --- | --- |
| Services | `themis-migrate`, `themis-api`, `themis-app`, `themis-worker`; SQLite, no broker |
| Ports | API `https://localhost:8443`, Web `https://localhost:8600`; published only on host loopback |
| Storage | `themis-data`; keep legacy VAP data separate, native migration refuses foreign databases |
| Security | Mandatory identities/TLS, non-root, read-only rootfs, capabilities dropped, live scans disabled |
| Scanners | Optional scanner image only on the worker; missing dependencies produce explicit partial coverage |
| Validation | Clean-wheel smoke plus an executable container suite (`make test-container`); all checks use loopback without live scans |

**Real scans, never fabricated:** `olympus themis run <scanner> --target <t>
--scope s.json --i-am-authorized --signed-manifest engagement.signed.json
--manifest-public-key approver.pub.pem --engagement-storage .olympus/engagements`
runs a real scanner only after verifying the signed authorization and binding its
digest to the result and audit. States remain explicit — `live` / `unavailable` /
`failed` / `disabled` / `simulation`. Simulation is produced **only** with
`--simulate`; a missing binary yields `unavailable`, never a fake finding. See
[`docs/scanner-matrix.md`](docs/scanner-matrix.md) and
[`docs/themis-execution-evidence.md`](docs/themis-execution-evidence.md).

A directly controlled routed lab may instead use an explicit `--lab-policy`.
That narrower path requires a signed HMAC activation record and exact eligible
CIDRs; each resolved address must be in both the Themis scope and lab allowlist.
It is mutually exclusive with manifest authorization and is never accepted by
API, Web, queued jobs, or workers. See [`docs/policy.md`](docs/policy.md).

External scanner **binaries** are installed independently or through the
optional native worker image. The maintained runtime does not use the archived
VAP installer or its Redis/Celery stack.

Olympus ships **native** implementations: `olympus argus …` (scope-first OSINT),
`olympus themis …` (specialist-engine control) and `olympus athena …`
(assessment orchestration). Their
capability contracts and provenance are pinned in
[`docs/parity/`](docs/parity) and [`docs/provenance.md`](docs/provenance.md);
Athena's architecture is [ADR-002](docs/architecture/adr-002-athena-target-architecture.md).
Exhaustive walkthroughs live in [`docs/reference.md`](docs/reference.md).

## 📄 Licence scope

Olympus-native code, including native Argus and Themis, is licensed under **GNU GPL-3.0** — see
[LICENSE](LICENSE). Third-party dependencies retain their applicable licences; the root licence does
not overwrite third-party licensing terms.
See [third-party notices](THIRD_PARTY_NOTICES.md) and
[provenance](docs/provenance.md).

## ⚠️ Legal & ethical use

Olympus is for **education and authorized** security testing only. Passive
modules query only publicly available information; active modules connect only to
targets inside a declared scope. Use it exclusively where you have **documented
permission** (your own systems, a signed engagement, or a lab you control).
Activities that need authorization stay gated by the engagement authorization
(the `--i-am-authorized` flag, a registered scope and, for active operations, a
signed manifest); a disclaimer does not replace permission. Misuse is your
responsibility alone.

Athena audit sequences are assigned transactionally by SQLite across CLI restarts and concurrent writers. Explicit duplicate sequences are rejected without overwriting history. See [ADR-008](docs/architecture/adr-008-durable-athena-audit.md) for upgrade guidance and the remaining state/audit crash-consistency limit.

## Community and collaboration

- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Security reports](SECURITY.md)
- [Accessibility](ACCESSIBILITY.md)
- [License](LICENSE)
