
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

> One scope-aware CLI for security assessment, detection, evidence collection and reporting.

<p align="center"><a href="https://olympus-security-phi.vercel.app"><strong>Live demo</strong></a> · <a href="docs/web-guide.md">Web guide</a> · <a href="SECURITY.md">Security</a> · <a href="CHANGELOG.md">Changelog</a></p>

## What is Olympus?

Olympus covers a security assessment from authorization to report, for offensive and
defensive work. Use it from the command line, from the terminal interface or from the
browser, in English or Italian.

- **One data contract.** The `Asset`, `Finding`, `Event`, `Evidence`, `Alert` and `Incident`
  written by one module are read by all the others without conversion.
- **Nothing outside the scope.** Every command that touches a live target first checks it
  against an explicit authorized scope, blocks what is outside and records it.
- **No invented results.** A missing scanner gives `unavailable`, incomplete coverage gives
  *partial*, and a simulation is produced only when you ask for it.

![The page of a finished job: outcome, findings by risk and report](docs/images/olympus-web.png)

*Synthetic data.*

## 🚀 Installation

Olympus requires **Python 3.11+**.

```bash
git clone https://github.com/chiaraberti13/olympus-security
cd olympus-security
python -m pip install -e ".[themis,report]"
olympus --version
```

`themis` adds the API and the web interface, `report` the PDF reports. See the
[installation guide](docs/install.md) for Docker, scanners and
[the platforms actually tested](docs/install.md#platforms-actually-tested).

## 🎯 Quick start

Every network-active command requires a scope file naming the domains you are authorized to
touch:

```bash
olympus scope init argus --allow example.com --output scope.json
olympus scope validate scope.json
olympus argus dns --domain example.com --scope scope.json
```

Themis scopes use their own contract. `--simulate` shows the whole path without contacting
the target:

```bash
olympus scope init themis --allow example.com --output themis-scope.json
olympus themis run nmap --target example.com --scope themis-scope.json --simulate
```

A real scan also needs a signed authorization: see [engagements](docs/engagements.md).

| I want to | Start here |
| --- | --- |
| Use the browser | [Web user guide](docs/web-guide.md) |
| Try it with invented data and test it | [Manual tests](docs/manual-testing.md) |
| Use the keyboard interface, `olympus ui` (Italian everywhere: `OLYMPUS_LANGUAGE=it`) | [Terminal interface guide](docs/tui.md) |
| Run API, web interface and workers | [Control plane guide](docs/control-plane.md) |
| Orchestrate a whole assessment | [`docs/professional-platform.md`](docs/professional-platform.md) |
| Look up a command | [CLI reference](docs/cli-reference.md) |

## 🧰 Modules

| Module | Entry point | What it does |
| --- | --- | --- |
| **Argus** | `olympus argus` | Passive OSINT and recon: DNS, WHOIS, web headers, IP, phone, email, attack surface changes. |
| **Athena** | `olympus athena` | Orchestrates an assessment: validated plans, bounded jobs, audit trail, report. |
| **Helios** | `olympus helios` | Network surface inside the scope. |
| **Artemis** | `olympus artemis` | Web application probing inside the scope. |
| **Proteus** | `olympus proteus` | Awareness campaigns, authorized and simulated. |
| **Hermes** | `olympus hermes` | Secrets and sensitive data in files and Git history, with SARIF output. |
| **Apollo** | `olympus apollo` | Detection rules on normalized events. |
| **Minerva** | `olympus minerva` | Incidents, evidence and chain of custody. |
| **Vulcan** | `olympus vulcan` | Deduplication, ranking, comparison between runs, explanations and reports. |
| **Metis** | `olympus metis` | CTI cases, indicator correlation and operational reports. |
| **Nemesis** | `olympus nemesis` | Offline audit of weak, default and reused credentials. |
| **Themis** | `olympus themis` | Runs external scanners within the scope, with durable jobs, API and web interface. |
| **Engagements** | `olympus engagement` | Engagement register, signed authorizations and revocations. |
| **Engines** | `olympus engines` | Pinned versions of external engines and verification of signed evidence. |
| **core** | `olympus core` | Shared data contract utilities. |

### External scanners

Themis integrates specialist scanners without copying them: they keep their own licences and
installation channels. Native for 25 of 31 catalogued engines. Today:

| Maturity | Count | Meaning |
| --- | --- | --- |
| `catalog-only` | 6 | Registry entry only; nothing executes. |
| `adapter-ready` | 10 | Adapter registered, parser unproven. |
| `offline-tested` | 0 | Parser proven against recorded output. |
| `live-tested` | 15 | Run end to end against a real engine. |
| **`production-ready`** | **0** | Live-tested **and** the full Definition of Done met. |

The tests compare this table with the code. `olympus themis capabilities` lists each engine;
see [scanner maturity](docs/scanner-maturity.md).

### Exit codes

The same for every command, so that a script never reads a [partial
run](docs/run-status.md) as clean:

| Code | Meaning |
| --- | --- |
| `0` | Clean: full coverage, nothing to report. |
| `1` | Findings are present. |
| `2` | Wrong usage or input. |
| `3` | The target is outside the authorized scope. |
| `4` | A required authorization is missing. |
| `5` | Partial: the findings are **not** exhaustive. |
| `6` | Failed: nothing was completed. |
| `7` | Cancelled on request. |
| `8` | A mandatory external engine is missing; nothing started. |

## 🗺️ Architecture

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

Only small typed ports talk to the network, so the tests are deterministic and offline. See
the [architecture decisions](docs/architecture/README.md).

## 🔐 Security model

- **Scope** checked before every live lookup; blocked targets are audited.
- **Explicit authorization** for sensitive OSINT (`--i-am-authorized`) and a **signed
  manifest** for active scans.
- **Protection from redirected targets**: addresses are resolved and checked again before each
  request (SSRF).
- **Limits** on time, output, concurrency and request rate, with safe maxima.
- **Secrets** read only from the environment, never logged, exported or reported.

The [threat model](docs/threat-model.md) lists the control behind each threat and what is not
covered yet. Report a vulnerability as described in [SECURITY.md](SECURITY.md). Configuration
is explained in [`docs/configuration.md`](docs/configuration.md).

## 🧪 Development

```bash
python -m pip install -e ".[dev,themis,report]"
make check
```

`make check` runs linting, strict typing, tests and coverage; the same checks run on every
push to `main`. Read [CONTRIBUTING.md](CONTRIBUTING.md), [how the tests are
organized](docs/testing.md) and the [roadmap](docs/ROADMAP.md) (in Italian).

## ⚠️ Legal & ethical use

Olympus is for **education and authorized** security testing only. Use it exclusively where
you have **documented permission**: your own systems, a signed engagement or a lab you
control. A disclaimer does not replace permission, and misuse is your responsibility alone.

## 📄 Licence

Olympus is licensed under **GNU GPL-3.0** ([LICENSE](LICENSE)). Third-party dependencies keep
their own licences: see [third-party notices](THIRD_PARTY_NOTICES.md) and
[provenance](docs/provenance.md).

[Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) ·
[Accessibility](ACCESSIBILITY.md)
