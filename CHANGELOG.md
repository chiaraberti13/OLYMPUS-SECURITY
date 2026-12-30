# Changelog

All notable changes to Olympus are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html): once a first
tagged release exists, breaking changes bump MAJOR, backward-compatible features
bump MINOR, and fixes bump PATCH.

Version 0.2.0 is the latest tagged release; changes since then are listed under
**Unreleased**.

## [Unreleased]

### Changed — `themis jobs` commands resolve the store through the backend factory (`DATA-2`/`TECH-3`)

- Every one-shot `themis jobs` maintenance command (`init`, `submit`, `list`,
  `status`, `cancel`, `work`, `prune`, `recover`, `backup`) now resolves its
  durable store through the shared `resolve_job_store` factory (via a new
  `_open_store` helper) instead of constructing `ThemisJobStore(Path(database))`
  directly. A `postgres(ql)://` DSN — or any unknown backend scheme — now **fails
  closed** with a readable USAGE error and **creates no stray SQLite file** named
  after the DSN, matching the worker, API and web control plane. SQLite paths and
  `sqlite://`/`file:` URLs behave exactly as before. This closes the DATA-2/TECH-3
  residual for the CLI maintenance surface (the concrete PostgreSQL adapter still
  requires a server and stays out of the offline perimeter).

### Added — real OpenVAS (`openvasd`) network-vulnerability API engine (`TOOLS-2`)

- Implemented **OpenVAS** as a first-class API engine
  (`src/olympus/themis/api_engines/openvas.py`, `olympus themis api-scan
  openvas`), turning the last `missing` suite capability **`network-scanner`**
  into `present`. The engine drives the Greenbone **`openvasd`** REST API end to
  end — `POST /scans` (create) → `POST /scans/{id}` (start) → poll `GET
  /scans/{id}/status` → `GET /scans/{id}/results` — authenticating with the
  `X-API-KEY` header, and maps each `alarm` result onto the shared `Finding`
  contract (VT `oid`, ip/port/protocol as evidence, `urn:oid:` reference). It
  runs on the scope-safe execution spine (authorization, scope/SSRF guard,
  live-enable gate, deadline, explicit `ExecutionState`), never echoes the API
  key, and is **offline-tested**: the parser is exercised against the upstream
  OpenAPI spec's own recorded result payloads (`greenbone/openvas-scanner`,
  `rust/api`) in `tests/unit/test_openvas_api_engine.py`. The live run against a
  real GVM stack + NVT feed is tracked under `TOOLS-3`/`QA-3`.
- Extended the API `HttpTransport` with a method/header-capable `HttpRequester`
  protocol (`send(...)` with POST bodies and custom headers; response headers
  now captured), keeping the existing GET path intact.
- Corrected the maturity ledger to match reality: **ZAP** (already implemented,
  with a signed live result committed 2026-12-28) is now declared
  **live-tested** rather than silently reading as catalog-only; both ZAP and
  OpenVAS are now recognised as real execution paths by the capability inventory,
  the maturity guard and the manifest invariants. `nessus`/`burp`/`acunetix`
  stay catalogue-only. Regenerated the engine inventory, SBOM (32 components),
  scanner matrix/maturity docs and the bilingual doc site.

### Added — governed kiterunner content-discovery engine (`REDK-4`)

- Added **kiterunner v1.0.2** (`assetnote/kiterunner`, Go, AGPL-3.0) to the
  governed Themis catalogue, now **31** scanners. kiterunner needs a wordlist and
  the assetnote wordlist host is not reachable from the isolated runner, so
  Olympus ships a small, versioned **default route wordlist in-repo**
  (`src/olympus/engines/kiterunner/routes.txt`) and always points `-w` at it — no
  external fetch, fully reproducible. `KiterunnerAdapter` runs `brute <url> -w
  <routes> -o text -q`, parses kiterunner's `AppendBytes` result grammar
  (`<METHOD> <STATUS> [bytes,words,lines] <url>`) into one `LOW` finding per
  discovered route (attack surface to review, not a proven weakness), and ignores
  the scan-options table and banner. Classified `active`; maturity `adapter-ready`
  with `tests/unit/test_kiterunner_adapter.py` as evidence; `in_scanner_image=false`
  + `TODO(TOOLS-4)`. Exposed on CLI/Web, IT translation added, docs regenerated.
  This closes REDK-4's engine set end-to-end (Ghauri, CRLFuzz, SSRFmap,
  kiterunner); only the common TOOLS-4/TOOLS-5 final checks (resource-profile
  pilot, image packaging) remain.

### Added — request-file engine contract + governed SSRFmap engine (`REDK-4`)

- Extended the shared `ScannerAdapter`/`ScanRequest` contract to support engines
  driven by a saved request file rather than a target on the command line.
  `ScanRequest` gained an optional `request_file`; `ScannerAdapter` gained
  `uses_request_file` and a `build_request_file` hook; `run()` materializes the
  request into a private temp dir (dir `0755` / file `0644` so the unprivileged
  sandbox user can read it — contents are the target's own HTTP request, no
  secrets) and removes it in a `finally`. Every existing adapter is unaffected
  (`uses_request_file` defaults to false). The adapter contract test now checks
  the host travels atomically inside the request file for these engines.
- Added **SSRFmap** (`swisskyrepo/SSRFmap@290e07d7`, MIT) to the governed Themis
  catalogue, now **30** scanners — the first request-file engine. `SsrfmapAdapter`
  builds a raw HTTP request for the scoped URL, injects the first query parameter
  (`-p`) via the least-intrusive `portscan` module (`-m`), and parses SSRFmap's
  ANSI-green success markers into `CWE-918` findings (HIGH, CRITICAL for write/RCE)
  — never echoing a retrieved secret value into evidence. Classified `intrusive`;
  maturity `adapter-ready` with `tests/unit/test_ssrfmap_adapter.py` as evidence;
  `in_scanner_image=false` + `TODO(TOOLS-4)`. Exposed on CLI/Web, IT translation
  added, docs regenerated.

### Added — governed CRLFuzz CRLF-injection engine (`REDK-4`)

- Added **CRLFuzz v1.4.1** (Go, `go install github.com/dwisiswant0/crlfuzz`, MIT)
  to the governed Themis engine catalogue, now **29** scanners. `CrlfuzzAdapter`
  runs single-URL mode (`-u`) and parses crlfuzz's real `[VLN] <url>` marker
  (ANSI green stripped), turning each confirmed URL into a HIGH `CWE-93` finding
  (CRLF injection / HTTP response splitting); an empty stream is a clean result,
  never a parse error. Classified `intrusive`; maturity `adapter-ready` with
  `tests/unit/test_crlfuzz_adapter.py` as evidence. Fits the url-token adapter
  contract like the other Go engines; kept out of the scanner image for now
  (`in_scanner_image=false` + `TODO(TOOLS-4)`) pending a measured resource
  profile. Exposed on CLI/Web, IT translation added, docs regenerated.
- Recorded **SSRFmap** as a design blocker (not a faked adapter): it requires a
  raw-request file + injectable parameter with no `-u URL` mode, which the
  current `ScannerAdapter`/`ScanRequest` url-token contract cannot express;
  unblocking it needs a request-file-based scan contract. See `docs/ROADMAP.md`.

### Added — governed Ghauri SQL-injection engine (`REDK-4`)

- Added **Ghauri 1.4.3** (git pin `18e3677…`, MIT) to the governed Themis engine
  catalogue, bringing it to **28** scanners. `GhauriAdapter` parses ghauri's real
  console grammar (`parameter '<name>' appears to be '<technique>' injectable`,
  ANSI stripped, interactive prompts disabled with `--batch --flush-session`) and
  turns each confirmed injection point into a CRITICAL `CWE-89` finding; a target
  connection error with no findings raises `ParseError` and one alongside findings
  flags partial coverage, exactly like the sqlmap adapter — a safe target is never
  reported as a failure. Classified `intrusive`; maturity `adapter-ready` with
  `tests/unit/test_ghauri_adapter.py` as evidence (parser exercised on synthetic,
  format-faithful 1.4.3 output). Exposed on CLI/Web through the generic engine
  surface, IT translation added, maturity/matrix docs and the docs site
  regenerated. Kept out of the scanner image for now (`in_scanner_image=false` +
  a `TODO(TOOLS-4)` line): ghauri is a git Python tool needing a dedicated venv,
  so image packaging and a measured resource profile are tracked, not faked.

### Fixed — register the AD attack-path scope kind (`REDK-2.1`)

- `olympus.scopes.documents` now registers the `helios-ad` scope kind, so
  `olympus scope init/validate helios-ad` covers the Active Directory
  attack-path scope like every other kind. Because an AD scope authorizes a set
  of AD domains (its own `extra="forbid"` schema) rather than the
  engagement-scoped `allowed_`/`excluded_` shape, `ScopeKind` gained an optional
  `build_document` hook that `build()` delegates to — the published
  `olympus.helios-ad-scope` schema and its goldens are unchanged. The AD builder
  rejects exclusions and `--port`, and the CLI `DEFAULT_AD_SCOPE` default is now
  classified as a read-only input (it reads the shipped example, it never
  writes), so the "no write default inside the repo" invariant still holds. This
  turns three previously-red tests green without weakening any invariant.

### Added — read-only AI workflow console (`AI-6`)

- `olympus.ai.console` is a pure read model (`summarize_pipeline_result` →
  `ConsoleView`) and `/ai` (`themis.web_views.ai_console`) is a read-only web
  page that reads back an `olympus.ai-pipeline-result` document — the same
  contract the pipeline and the API emit — and shows its task graph (action,
  class, gate, status), checkpoint state, costs (calls/tokens) and the
  independent verifier's verdict. It plans nothing, runs nothing, fetches
  nothing and stores nothing, and is gated by the same `athena:read` scope as the
  other orchestration views, with CSRF, a size cap and static fail-closed error
  messages.
- Honours the WEB-8 invariant: every step shows its epistemic standing
  (`verified` only when the independent verifier raised no violation against it,
  otherwise `recorded-unverified`; refused/skipped/failed shown as-is), no gap is
  hidden, and a document claiming `ok` while carrying violations is treated as
  not clean.
- Adds the lab-free bilingual strings (IT/EN), the `WEB_ONLY` surface-contract
  entries and regenerated `api-surface`/`api-reference`. Tested by
  `tests/unit/test_ai_console.py` (8) and six web-parity tests in
  `test_themis_web.py`.

### Added — live purple generation and signed exercise evidence (`PURPLE-1`, `VAL-2`, `VAL-3`)

- `olympus.athena.purple_live` closes the live residue the three items shared.
  It projects the real `ScanResult` a scan produced under the Themis authority
  (scope-gated, sandboxed, audited) into faithful Apollo `network.scan`
  telemetry — the network-service-discovery action (ATT&CK `T1046`) really ran,
  so this is generation, not a replay — runs it through the **same** Apollo
  engine and `athena.purple.evaluate_detection_exercise`, and seals the exercise
  as a versioned Ed25519-signed evidence document (`olympus.purple-exercise-evidence`
  1.0.0) whose SHA-256 digest is a real `core.references.evidence_reference` a
  `VAL-2` lifecycle closure can cite.
- Adds the lab detection rule `APL-PURPLE-NETWORK-SERVICE-SCAN`
  (`examples/input/apollo-purple-live`) for `T1046`.
- `VAL-3`'s honesty invariant holds live: a technique the lab detections do not
  cover is a real gap, never scored as detected because a scan ran.
- Validated live (`tests/live_lab/test_ai_themis_live.py`): a real nmap scan
  drives detection of `T1046`, the signed evidence verifies, and an uncovered
  technique is reported as a gap. Offline unit tests
  (`tests/unit/test_athena_purple_live.py`) use the real rule and signing
  primitives.
- Fixes a latent flake in the live-lab port fixture: the free-port probe now
  mirrors the server's `SO_REUSEADDR` and only picks ports inside `nmap -F`, so
  a port left in TIME_WAIT no longer pushes selection onto a port the fast scan
  would miss.
- With these three FEATURE_DONE, `AI-4`'s upstream dependencies are met: the
  specialized-agent Purple cycle now has real simulation, detection outcome and
  retest evidence, and `AI-4` is FEATURE_DONE (lab-in-CI automation `QA-3`
  tracked separately).

### Added — self-healing resume of interrupted runs (`AI-5`)

- `olympus.ai.recovery` is the self-healing wrapper around the orchestrator's
  `resume`: it accepts a checkpoint that may have come from untrusted durable
  storage, parses it fail-closed (`OrchestratorCheckpoint.from_dict`; a malformed
  or hostile document raises `RecoveryError`), resumes under the current
  authority and approvals, and returns a `SelfHealingReport` that states what was
  *trusted* (a completed step, not re-run), *re-authorized* (attempted again and
  re-gated), and *refused on resume*.
- It makes the two AI-5 invariants observable: an interrupted task resumes
  without repeating an active effect already performed (a completed active step
  is trusted, never re-executed), and re-running outside authorization is refused
  (a step whose authorization was withdrawn is re-gated and refused, never run).
  A tampered checkpoint cannot vouch for a step whose dependencies did not
  complete in the current execution. Off by default (resume raises
  `OrchestratorDisabledError` when the flag is unset).
- Tested offline with an authority that counts executions
  (`tests/unit/test_ai_recovery.py`) and validated live
  (`tests/live_lab/test_ai_themis_live.py::test_resume_does_not_rerun_a_completed_real_scan`):
  after a completed real nmap scan, the resume trusts it and nmap does not run a
  second time.

### Added — specialized Purple-cycle agents (`AI-4`)

- `olympus.ai.agents` is the AI-4 agent layer: not a parallel engine, but a
  deterministic composition of the already-verified pieces into the end-to-end
  Purple cycle. **Red** proposes a controlled verification (`planner.build_plan`)
  and runs it through the gated pipeline (`pipeline.run_goal`, the live Themis
  authority, signed evidence) — it never executes directly. **Blue** assesses the
  observed findings against the loaded detection rules (ATT&CK coverage via
  `apollo.attack`; findings with no correlation support are flagged as *candidate*
  gaps, never asserted). **Purple** correlates the findings (`vulcan.correlate`,
  each correlation keeping its epistemic class) and emits an ATT&CK Navigator
  layer. **Verifier** is the pipeline's own independent trail audit, surfaced.
  **Remediation** proposes a fix per finding and requires a retest: a proposal is
  never `resolved` until `record_retest(passed=True)` is recorded — the VAL-2
  rule made structural (no constructor or mutator closes a finding without a
  retest).
- `ThemisExecutionAuthority` now retains the real `ScanResult` of each executed
  scan, so the agents read the observed findings a real run produced.
- Epistemic honesty is structural: observed findings are facts, correlations
  keep their class, gaps and remediation are proposals, and nothing promotes one
  to another; the layer stays off by default (the pipeline refuses when the flag
  is off). Tested offline with an injected authority
  (`tests/unit/test_ai_agents.py`) and validated live over a real nmap scan
  (`tests/live_lab/test_ai_themis_live.py::test_purple_cycle_over_a_real_scan`).
- `AI-4` lands as PARTIAL: its full acceptance (an authorized reproducible Purple
  lab with an expected outcome per agent, and retest-validated closure) also
  depends on `PURPLE-1`, `VAL-2` and `VAL-3`, which are still in progress.

### Added — real local-LLM runtime provider (`AI-2`)

- `olympus.ai.local_runtime.LocalSubprocessProvider` is the real local runtime
  the router's `ModelProvider` port was designed for: it executes a local
  llama.cpp/Ollama-class inference binary against local weights and returns its
  completion — no data leaves the machine. It carries the project's subprocess
  invariants: a fixed argument vector (the prompt is one argv element, never a
  shell string), resource limits and a timeout applied in the child before exec,
  a bounded amount of captured output, and a minimal environment.
- It is fail-closed: `available()` is false unless both the binary and the
  weights are present and executable/readable, so `default_router` — now
  ordering injected providers ahead of the always-available deterministic
  provider — transparently falls back to the deterministic provider when no real
  runtime is installed, and a non-zero exit, timeout or empty output raises
  `LocalRuntimeError` rather than fabricating a completion.
- Exercised against a real OS process (an executable stand-in honouring the same
  `-m/-n/-p` CLI contract, not a mock) in `tests/unit/test_ai_local_runtime.py`:
  exec path, argv vector, output capture, fail-closed behaviour, router
  preference, and that shell metacharacters in a prompt are inert.
- Known open external impediment: live validation against **production weights**
  is not possible in this cloud session because the model-weight hosts
  (huggingface.co, ollama.com, registry.ollama.ai) are refused by the network
  allowlist (HTTP 403). The adapter is ready for an operator-installed runtime.

### Added — live Themis execution authority: AI-1 ↔ Themis wiring (`AI-1` / `API-3`)

- `olympus.ai.themis_authority.ThemisExecutionAuthority` is the production
  implementation of the orchestrator's `ExecutionAuthority` port: it maps an
  `AgentAction` onto a real `ThemisApplicationService` run. It carries no
  scanning logic of its own, so Themis stays the single authority for scope,
  isolation and authorization (ADR-011); the AI layer decides *what* to attempt,
  never *how* to run it. This is the seam the pipeline (`run_goal`) was built
  around, so the orchestrator now drives real engines without any change to its
  gating or verification.
- Defense in depth: `authorize` loads the real scope file and applies the
  canonical `ensure_allowed` gate (no network, fail-closed) before anything
  runs, and `execute` dispatches to the Themis application, which re-checks
  authorization and scope itself before touching an engine. Read-only
  coordinator steps (`ingest-findings`, `correlate`) touch no engine.
- Validated live, end to end, with a real engine: `tests/live_lab/test_ai_themis_live.py`
  (opt-in, `live_lab`-marked, outside the default gate) runs the whole pipeline —
  plan → gate → authorize → execute → checkpoint → independent verification — with
  **real nmap** under the Themis sandbox (dropped to an unprivileged user, with
  resource caps) against a throw-away HTTP service on `127.0.0.1`; an
  out-of-scope target and an unauthorized engagement are both refused without
  starting the engine. The authority can also produce a **signed evidence
  manifest** per scan (injected signer, never a private key in the request),
  verified live from a real run. With this, `AI-1` is FEATURE_DONE.
- Known open external impediment (tracked under `AI-2`): a real local-LLM
  runtime adapter cannot be validated live here because the model-weight hosts
  (huggingface.co, ollama.com, registry.ollama.ai) are refused by the network
  allowlist (HTTP 403). Independent work continues.

### Added — AI orchestration pipeline: plan → coordinate → verify (`AI-1`)

- `olympus.ai.pipeline.run_goal` composes the three deterministic halves of the
  AI layer into one gated entry point: the planner compiles a declarative goal,
  the orchestrator schedules it (gating every step and delegating execution to
  the injected `ExecutionAuthority`), and the verifier independently re-derives
  whether the run was sound. It returns a `PipelineResult` carrying the plan, the
  outcomes, the checkpoint and the verification verdict, so a caller can reject
  an unsound run without trusting its own trail.
- The pipeline owns no execution and no authority: the authority and approval
  gate are injected ports, so it is unit-tested offline with doubles and is the
  seam where the live Themis authority is wired in (`API-3`) without changing the
  gating or the verification. It stays fail-closed — the orchestrator refuses
  when the AI feature flag is off, a malformed goal is refused by the planner
  before anything executes, and a budget is enforced and surfaced. Tested in
  `tests/unit/test_ai_pipeline.py`. With this the **offline** arc of `AI-1` is
  complete (planner, coordinator, verifier, memory and model router); the only
  remaining `AI-1` residue is wiring the live Themis authority (`API-3`).

### Added — deterministic AI run verifier (`AI-1`)

- `olympus.ai.verifier` is the independent check that the AI coordinator did what
  it claims. Given a plan (the `AgentAction` graph) and a run's recorded
  outcomes, it re-derives from first principles whether the trail is internally
  sound, so a drifted, truncated, padded or tampered trail is caught instead of
  trusted. It is pure, offline and deterministic — it re-executes nothing and
  reaches no authority, reuses the orchestrator's own gating matrix (`gate_for`)
  rather than re-encoding it, and returns a sorted list of concrete violations,
  never an opaque score.
- Fail-closed: anything it cannot reconcile is a violation and a report with any
  violation is not `ok`. Invariants enforced: coverage (every planned action has
  exactly one outcome, no outcome for an unplanned action), valid status,
  DEC-14 gate match, dependency integrity (a `ran` step has every dependency
  `ran`; a `skipped` step has at least one dependency that did not run), budget
  (spend within limits when a budget and checkpoint are supplied) and checkpoint
  consistency (completed/refused/skipped/failed sets match the outcomes).
  `verify_checkpoint_dict` parses an untrusted checkpoint mapping with the
  orchestrator's fail-closed `from_dict` before verifying. Verifying executes
  nothing, so it is not gated by the AI feature flag. Tested offline end to end
  (Planner → Orchestrator → Verifier) in `tests/unit/test_ai_verifier.py`.

### Added — deterministic AI task planner (`AI-1`)

- `olympus.ai.planner` compiles a declarative goal (`PlanRequest`: a target and
  the scanners to run, with optional read-only `ingest-findings` and `correlate`
  analysis steps) into the `AgentAction` graph the orchestrator already
  schedules — the upstream half of the coordinator, which previously required a
  hand-built graph. It is pure, offline and deterministic (no model, same
  request → same graph) and reuses the single reviewed risk classification in
  `olympus.integrations.activity` rather than re-deriving risk.
- Fail-closed by construction: a blank target, an empty or over-long scanner
  list, or an unknown or duplicated scanner raises `PlanError` before any action
  is produced (no partial graph). Each scanner step's `ActionClass` is derived
  from its `RiskClass` so risk is never understated — a passive **or** active
  scanner becomes an `ACTIVE` step (needs the authority's authorization), an
  intrusive scanner becomes a `DESTRUCTIVE` step (needs human approval too), and
  a prohibited class is refused outright. Scans depend on the read-only ingest
  step; `correlate` depends on every scan. Building a plan executes nothing, so
  it is not gated by the AI feature flag; the orchestrator that runs it stays
  gated. Tested offline end to end (Planner → Orchestrator) in
  `tests/unit/test_ai_planner.py`.

### Added — native dnsx / naabu / amass recon adapters (`RED-1`)

- Three new native, offline, scope-gated Themis scanner adapters, taking the
  vendored catalogue from 24 to 27 integrations (`SCANNER_COUNT`, native
  adapters 21/27): `olympus.themis.adapters.dnsx` resolves a host's DNS records
  (A/AAAA/CNAME) into INFO disclosure findings carrying the resolved addresses
  as evidence; `olympus.themis.adapters.naabu` reports open TCP ports as INFO
  findings (`host:port`, out-of-range ports rejected); and
  `olympus.themis.adapters.amass` enumerates subdomains in **passive mode only**
  (like subfinder). Each adapter parses **both** the tool's JSON output and its
  plain-text output, so a version or flag difference never reads as a silently
  clean result, and each applies **defensive scope-gating** (a result is kept
  only when genuinely under the authorized host/domain), atomic argv tokens
  (no shell strings), de-duplication, the shared JSON-depth guard, and treats
  empty output as an honest zero result rather than a failure.
- New pinned `engine.toml` manifests for the three engines, upstream-verified
  via `olympus engines check-updates` (`dnsx` v1.3.1, `naabu` v2.8.0, `amass`
  v4.2.0). All three are kept out of the scanner image
  (`in_scanner_image = false`, documented with `TODO(TOOLS-4)`) until a pilot
  review measures their timeout/resource profile, so they stay honestly
  `adapter-ready`. Risk classification: `amass` PASSIVE (passive enumeration
  only), `dnsx` and `naabu` ACTIVE. Maturity histogram: `adapter-ready` 6,
  `catalog-only` 6.
- Per-adapter offline tests (`tests/unit/test_{dnsx,naabu,amass}_adapter.py`)
  plus the shared adapter contract, Italian i18n parity for the new strings, and
  regenerated generated docs (scanner matrix, maturity status, engine inventory,
  CLI reference). Residue, not closable offline: promotion to `live-tested`
  against an authorized host/domain in an isolated lab.

### Added — per-engagement egress allowlist generator (`SEC-3`)

- `olympus.themis.sandbox.build_egress_allowlist` compiles a validated
  engagement scope (in-scope IPv4/IPv6 addresses and CIDRs, authorized TCP
  ports, DNS resolver addresses) into a **fail-closed nftables ruleset**
  (`EgressAllowlist.to_nftables`): the `output` chain defaults to `drop`, only
  loopback and return traffic (`ct state established,related`) are allowed, DNS
  is permitted solely to the authorized resolvers (udp/tcp 53), and in-scope
  destinations are reachable only on the authorized ports — everything else is
  denied at the kernel, as defense in depth behind the application-layer scope
  gate. The builder is pure and deterministic (sorted, de-duplicated, bounded),
  rejects hostnames (an egress filter matches addresses, not names) and malformed
  values, and an empty scope yields a ruleset that permits no egress at all
  (never fail-open). Exposed as `olympus themis egress-allowlist --scope … --port …
  [--resolver …] [--output …]`, which reads a validated engagement scope file,
  takes its in-scope IP addresses and CIDRs as the egress destinations (names are
  not emitted), and prints or writes (0600) the ruleset. Tested in
  `tests/unit/test_sandbox_egress.py`. `SEC-3` stays in progress; applying the
  ruleset to a live external engagement interface with a signed lab proof remains.

### Changed — Model Router egress redaction now masks IPv6 (`AI-2`)

- `olympus.ai.router.redact` — the last line before an opt-in external model
  egress — now masks **IPv6** addresses (full and `::`-compressed forms) in
  addition to IPv4, emails and the engagement's target terms, so an IPv6 target
  can no longer leak across the perimeter (DEC-13 / DATA-3). The pattern requires
  real hex groups around every `::` and uses word-boundary guards, so a bare `::`
  or a non-address qualifier such as `std::vector` is left intact. Tested in
  `tests/unit/test_ai_router.py`.

### Added — orchestrator budget control and checkpoint recovery (`AI-1`)

- `olympus.ai.orchestrator` gains deterministic, offline **budget control** and
  **checkpoint recovery**. A run may carry a `Budget` (`max_calls`, `max_tokens`)
  that is checked *before* a step is delegated to the execution authority, so an
  over-budget step is refused (never executed) and its dependents skipped —
  fail-closed. `OrchestratorCheckpoint` is a deterministic snapshot (completed /
  refused / skipped / failed steps, spend, trail; `to_dict`/`from_dict`
  round-trip, fail-closed on malformed input) and `resume(actions, checkpoint)`
  continues a run: only previously **completed** steps are trusted and not
  re-executed, while every other step is attempted again and **re-gated**, so
  recovery never replays an authorized action nor skips a fresh authorization
  check — it cannot become a way around the authority. A step whose execution
  raises is recorded as `failed` and retried on resume. Tested in
  `tests/unit/test_ai_orchestrator.py` (15 invariants). `AI-1` stays in progress;
  the full Planner/Coordinator/Verifier/Memory components and the live Themis
  wiring (`API-3`) remain.

### Added — Active Directory attack-path analysis core (`REDK-2`, partial)

- `olympus.helios.attack_path` — the offline analysis core for authorized
  Active Directory attack-path mapping (BloodHound/SharpHound-style). An
  `AttackPathScope` (authorized AD domains) gates the analysis: a principal
  outside scope, and every edge touching it, is dropped, so a third party's
  directory is never analysed. Collection is an injectable `DirectoryCollector`
  port (live SharpHound/Impacket/NetExec stays with the operator and feeds the
  port a snapshot); `parse_directory` is a pure parser tested offline against a
  synthetic dataset. `find_attack_paths` computes the shortest escalation route
  (BFS) from each owned foothold to each high-value target, ranked
  deterministically, with severity by path length and a remediation hint (the
  first grantable right to cut). No secret material is read — only identities
  and edge types — and `assess_attack_paths` is fail-closed without explicit
  authorization. Output maps to the shared `Finding` contract (`Source.HELIOS`,
  tag `attack-path`), so Vulcan correlation consumes it with no new format.
  Payloads are bounded in size and JSON depth. The remediation hint
  distinguishes a grantable ACL to cut from a lateral edge to review/limit.
  Synthetic dataset under `tests/fixtures/helios/ad/`; tested in
  `tests/unit/test_helios_attack_path.py`.
- `olympus helios attack-path` — offline CLI analyzer of an already-collected
  directory snapshot (fed through the `DirectoryCollector` port): fail-closed
  `--i-am-authorized`, JSON manifest, `--output` written 0600, canonical exit
  codes (findings / ok / not-authorized / usage). Examples under
  `examples/input/helios-ad-*.json`.
- `POST /helios/attack-paths` — offline Web analyzer on the `/helios` page
  (CSRF-protected, size-capped): a pasted authorized scope plus a recorded
  snapshot render the ranked attack-path table (target, steps, severity,
  remediation). No network or collection happens in the Web; it stores nothing.
  Marks `REDK-2` FEATURE_DONE — only live-lab validation against an authorized
  AD remains, deferred to the operator (consistent with `OSINT-7`).

### Added — reproducible AI evaluation harness (`AI-7`)

- `olympus.ai.eval_harness` — a deterministic, offline quality gate for the AI
  workflows (ADR-012 / `DEC-16`). It reuses the existing Purple evaluation path
  (`athena.purple`) rather than adding a scoring engine, scores a committed corpus
  into honest metrics (detection coverage, gap count, false-positive rate,
  reproducibility) and measures "improvement" as a delta against a committed
  baseline — never an opaque learned score; a non-reproducible run is a
  regression. `run_eval_suite` reports improved/regressed/new cases
  deterministically and `regressed` is the fail condition. Additive (weakens no
  existing gate); the committed corpus and baseline live under
  `tests/fixtures/ai/eval/`. Tested in `tests/unit/test_ai_eval_harness.py`.

### Added — verifiable Fact Graph for the optional AI layer (`AI-3`)

- `olympus.ai.fact_graph` — a pure, offline knowledge substrate where every node
  and edge is an assertion carrying its own provenance: source, `Confidence`,
  `EpistemicClass` (the shared `EXPL-1`/`CORR-1` taxonomy) and backing custody
  evidence (custody id or SHA-256 digest; free-text diagnostics are dropped). Its
  invariant is **non-promotion**: combining two assertions about the same node or
  edge keeps the weaker epistemic class and the lower confidence, and no API
  raises an assertion's standing, so a lead or hypothesis is never upgraded to a
  fact. `facts()` exposes only the demonstrable tier. Builds by reusing the Argus
  investigation graph and Vulcan correlations; deterministic `to_dict` with a
  round-tripping `from_dict`; no network in the core. Off by default with the AI
  layer (ADR-011). Tested in `tests/unit/test_ai_fact_graph.py`.

### Added — owner go-live runbook (wave 5)

- `docs/owner-go-live-runbook.md` consolidates, in order and with the
  verification for each, the Definition-of-Done items that need the owner, an
  authorized lab or a person: re-activating `main` branch protection, turning on
  PyPI publishing, the licensing sign-off, the demo backend host, the lab-gated
  live validations, and the screen-reader / Azure checks. It points to the
  existing `release.md` and `deploy-split.md` rather than restating them.

### Security — redact password abbreviations in untrusted output

- `is_sensitive_key` — the single platform-wide predicate used by the
  structured-audit, argv and Themis evidence redactors — now treats `passwd`,
  `pwd` and `passphrase` as secret-bearing, so untrusted scanner output such as
  `db_passwd: …` or `pwd=…` is redacted rather than surfaced. Bare `pass` was
  deliberately excluded to avoid over-redacting benign names (`bypass`,
  `compass`, `passive`). From an independent review of the security-critical
  core, which otherwise found no high-impact defects. See
  `docs/verify/2026-12-29-consolidation-gate.md`.

### Fixed — `olympus themis maturity` works on a plain installed package

- Default mode rendered the maturity block from the ledger but also read the
  committed `docs/scanner-maturity.md` unconditionally, so on a clean
  (non-repository) install it exited with a raw filesystem error. The doc is now
  read only for `--check` / `--write` (the repository/CI drift paths); default
  mode renders from the ledger alone. Surfaced by a clean-checkout install
  verification (REL-1); regression test added.

### Validated — install from a clean checkout (REL-1)

- Exported the published tree with `git archive`, installed it into a fresh
  virtual environment, and exercised the installed `olympus` CLI from outside
  the source tree: `pip install` succeeds, `--version` is `0.2.0`, every module
  is wired, and imports resolve from `site-packages`. See
  `docs/verify/2026-12-29-clean-checkout-install.md`. Upgrade/rollback and the
  PyPI release itself remain owner-gated (CICD-3).

### Fixed — findings from an independent review of the new recon code

- **Security (Argus device discovery):** the Shodan live adapter sent the API
  key in the request query string, so a transport error whose message echoed the
  URL would carry the key into `DeviceRun.errors` and the saved manifest (the
  platform redactor does not treat a bare `key` param as sensitive). The adapter
  now sanitizes any transport error to the exception type alone and drops the
  chained cause, so the key can never reach a surfaced string. Regression test
  added.
- **Robustness (untrusted JSON):** `parse_host_search` (Argus) and
  `parse_github_code_search` / `analyze_recorded` (Hermes) decoded third-party
  index responses without the shared JSON-depth guard every Themis adapter uses,
  so a deeply nested response could exhaust the interpreter stack
  (`RecursionError`) — uncaught on the offline web-viewer path. Both now bound
  nesting before decoding. Regression tests added.
- **Correctness (subfinder adapter):** an empty `subfinder` stdout on a
  successful run is a genuine zero-subdomain result, not a parse failure; the
  adapter now returns no findings instead of reporting the scan FAILED.
- **Cleanup:** removed the unused `ExposureScope.authorizes_domain` and corrected
  the scope docstring (declared domains are validated and recorded but do not
  currently filter results); the Argus scope now parses its CIDR networks once
  (cached by content) instead of per matched record.

### Validated — real-browser check of the offline exposure analyzers

- Added a real-browser (Playwright/Chromium) integration test and a `verify/`
  evidence note for the offline, scope-gated exposure analyzers on the Themis
  control plane (`POST /hermes/exposure`, `POST /argus/device-exposure`). A real
  browser signs in, submits a synthetic recorded response, and asserts the
  rendered result — Hermes shows the secret only masked (never the raw value in
  the result), Argus shows only exposure metadata (no device content) — with an
  axe-core WCAG 2.2 A/AA audit of the populated result and reflow at 320/1280 px.

### Added — Themis native theHarvester adapter (RED-1)

- New `olympus.themis.adapters.theharvester` turns the catalogued `theharvester`
  engine into a real native adapter for passive OSINT footprinting. It parses
  theHarvester's stdout report sections (`[*] … found:`), extracting discovered
  hosts/subdomains **and exposed e-mail addresses** (phishing/OSINT surface),
  each as an INFO disclosure finding. Both are **scope-gated defensively**: a
  host is kept only when it is the scoped domain or a genuine subdomain of it,
  and an e-mail only when its domain part is in scope, so a look-alike host or an
  unrelated address returned by a public source is dropped. The domain travels as
  a single atomic argv token, passive data sources are pinned via `-b`, and
  results are de-duplicated and length-bounded. Promoted from catalog-only to
  **adapter-ready**; offline evidence in `tests/unit/test_theharvester_adapter.py`.
  Italian translations added; generated docs and both READMEs updated
  (native 18/24, adapter-ready 3).

### Added — Themis native subfinder adapter (RED-1)

- New `olympus.themis.adapters.subfinder` turns the catalogued `subfinder`
  engine into a real native adapter for passive subdomain enumeration. It parses
  both subfinder output shapes — the `-oJ` JSON-lines form and the legacy
  bare-hostname form — so a version/flag difference never reads as "no
  subdomains". Each discovered host becomes an INFO disclosure finding (passive
  recon surfaces attack surface, it does not assert a vulnerability) and is
  **scope-gated defensively**: a result is kept only when it is the scoped domain
  itself or a genuine subdomain of it, so a look-alike host returned by a public
  source is dropped. The domain travels as a single atomic argv token (never a
  shell string), results are de-duplicated and length-bounded, and the shared
  JSON-depth guard rejects hostile output. The engine is promoted from
  catalog-only to **adapter-ready** in `olympus catalog`, proven offline on
  format-faithful output and held to the shared adapter contract. Italian
  translations added.

### Added — Argus scope-gated exposed-device discovery (OSINT-7)

- New `src/olympus/argus/devices.py` and `olympus argus devices` enumerate an
  **authorized** organization's exposed devices, cameras and IoT from an
  internet-wide index (Shodan/Censys-style), to shrink attack surface. Every
  query is constrained to a `DeviceScope` (authorized CIDR networks and
  domains); a record whose address is not in an authorized network and whose
  hostname is not under an authorized domain is dropped, so third-party devices
  are never reported. **No device content is accessed** — only exposure
  metadata (address, port, transport, service, device type) is kept; banners,
  response bodies, screenshots and certificates are discarded. High-risk
  services/ports (telnet, RDP, VNC, SMB, FTP, RTSP, …) are flagged HIGH. The
  search client is an injected `Protocol` port, so the scope/parse logic is
  tested offline against recorded responses, with a thin live adapter
  (`ShodanHostSearchClient`) over the shared `HttpClient`. `assess_devices` is
  fail-closed (authorization required first), de-dupes by address:port, and
  records a per-query failure instead of aborting; results correlate with
  `Finding` (`Source.ARGUS`). The CLI prints a JSON manifest and exits
  findings/partial/failed/not-authorized/usage. The `/argus` web page gains an
  **offline** exposed-device analyzer (`POST /argus/device-exposure`) that
  parses a pasted recorded response against the scope with no network access.
  Example scope at `examples/input/argus-devices.json`. Italian translations
  added.

### Fixed

- The EXPO-1 example scope was shipped as `hermes-exposure-scope.json`, which the
  shipped-example scope validator matched by its `*-scope.json` glob and could
  not validate (it is a Pydantic exposure scope, not a generic `olympus scope`
  document). Renamed to `examples/input/hermes-exposure.json`.

### Added — Hermes authorized public-exposure assessment (EXPO-1)

- New `src/olympus/hermes/exposure.py` and `olympus hermes exposure` discover
  what of an **authorized** organization is already exposed publicly: secrets in
  public repositories (code search) and objects in open cloud buckets. Every
  query is constrained to an explicit `ExposureScope` (authorized GitHub owners,
  domains and bucket names); any result outside the scope is dropped, so
  third-party assets are never surfaced. Retrieved content is run through the
  Hermes secret scanner and reported **masked** only — a raw value is never
  stored or returned — so an exposure correlates directly with Hermes findings
  (`Finding`, `Source.HERMES`). The network clients are injected `Protocol`
  ports, so the scope/redaction/parsing logic is tested offline against recorded
  responses, with thin live adapters (`GitHubCodeSearchClient`, `S3BucketClient`)
  over the shared `HttpClient`. `assess_exposure` is fail-closed: it requires
  documented authorization before any client is called, and records a per-source
  failure instead of aborting the run. The CLI prints a JSON manifest and exits
  findings/partial/failed/not-authorized/usage accordingly. The `/hermes` web
  page gains an **offline** exposure analyzer (`POST /hermes/exposure`) that
  parses a pasted recorded response against the authorized scope with no network
  access. Example scope at `examples/input/hermes-exposure.json`. Italian
  translations added.

### Added — Artemis visual perimeter triage: authorized snapshot capture (ART-1)

- New `src/olympus/artemis/snapshot.py` and `olympus artemis snapshot` render
  in-scope web services with the headless Chromium shipped with the environment
  (EyeWitness/gowitness territory, kept inside Olympus's rules). Capture is a
  live operation, so it is gated on documented authorization
  (`--i-am-authorized`) and every target is checked against the engagement scope
  before a byte leaves the host; an out-of-scope target is audited and skipped,
  not fatal. Each page is written as a PNG (0600) with a `gallery.json` manifest
  (0600) that embeds a validated inline PNG thumbnail. The browser is driven
  through a `Screenshotter` port, so the capture logic is pure and unit-tested
  with an in-memory double while the real `PlaywrightScreenshotter` (headless,
  `--no-sandbox`, navigation timeout, fixed viewport) is covered by an
  integration test against a loopback server. The `/artemis` web page gains an
  **offline** gallery viewer (`POST /artemis/snapshot-gallery`) that renders a
  pasted manifest — it performs no capture and no network access, and only
  emits inline `data:image/png;base64` thumbnails it has validated, never
  arbitrary markup. The CLI exits partial when some targets fail and failed when
  none capture. Italian translations added.

### Added — Defensive honeytokens / canaries (DEF-1)

- New `src/olympus/apollo/honeytoken.py`, `olympus apollo honeytoken-gen` and
  `honeytoken-scan`, and an `/apollo` web form generate a honeytoken — bait with
  no legitimate use (a beacon URL, a canary hostname, or a document marker
  string) — and later correlate collected logs against it. Any access to the
  bait is suspicious by construction. Generation is offline and deterministic
  under injected slug/clock sources, the canary domain is validated as a host
  the defender controls, and the registry is persisted owner-only (0600).
  Correlation is an exact match (case-insensitive for hostnames and markers) of
  a planted artifact in the supplied text; a hit promotes to a HIGH-severity
  `Finding` carrying the matching line as evidence. The feature is explicitly
  defensive: stated limitations make clear it only detects access to your own
  infrastructure, that a trigger is evidence of access and never attribution,
  and that it collects no personal data on its own. The CLI exits with the
  findings code on a trigger and OK when the logs are clean. A new `honeytoken`
  id kind (`HNT-`) was added. Italian translations added.

### Added — Argus investigation-graph interchange export and versioned site registry (OSINT-4)

- `Investigation` graphs now export to a **Maltego connectivity CSV**
  (`to_maltego_csv`) alongside the existing GraphML, Graphviz DOT and Mermaid
  renderers. The CSV is deterministic — rows are sorted, isolated nodes are
  emitted as source-only rows so a lone entity is never dropped, and values
  containing the separator are quoted — so it is safe to version or diff. The
  CLI gains `olympus argus investigate --maltego PATH` (written 0600), and the
  `/argus` web page gains an offline **graph-export** form (`POST
  /argus/graph-export`) that converts a pasted investigation JSON into any of
  the four formats with no network access.
- The account-enumeration **site registry** is now a versioned document
  (`{"schema_version": "1.0.0", "sites": [...]}`) validated on load: a registry
  of the same major whose minor is not newer than the build is accepted, and the
  historical bare JSON array still loads for backward compatibility. The shipped
  registry was broadened to 32 well-known public sites, all HTTPS and
  declarative. Italian translations added.

### Added — Metis sanctions / watchlist screening for engagement due-diligence (INTEL-2)

- New `src/olympus/metis/sanctions.py` and `olympus metis screen` screen a subject
  (organization name or domain) against an open sanctions dataset in the
  OpenSanctions entity shape (the form OFAC SDN and many lists are published in).
  `parse_opensanctions` reads a JSON array, a `results`/`entities` envelope or
  NDJSON; `screen_subject` matches **exactly** on a normalized name/alias — no
  fuzzy or substring matching that could manufacture a hit. A `ScreeningReport`
  carries the source, the dataset size and explicit limitations: a match is a
  potential namesake requiring manual verification, not a determination that the
  subject is sanctioned; transliteration variants are not detected. A live
  `OpenSanctionsSearchSource` wraps the read-only search API over the injected
  `HttpClient`; the deterministic exact match is still applied locally, so a
  fuzzy candidate never becomes a reported hit on its own. The CLI exits 1 on a
  match and 0 when clear, with an owner-only (0600) JSON export, and the `/metis`
  web page gains a matching paste form (`POST /metis/screen`). Offline, no network
  in tests; Italian translations added.

### Changed — Apollo rule contract evolved to 1.1.0 with faithful Sigma matchers (DET-1 complete)

- The published `olympus.apollo-rule` contract is now **1.1.0**. Alongside the
  existing exact, case-sensitive `conditions`, a rule may carry `matchers`: a new
  `FieldMatch` predicate with an operator (`equals`, `contains`, `startswith`,
  `endswith`, `wildcard`). Evaluation ANDs all matchers (and all conditions) and
  ORs the values within a matcher; `contains`/`startswith`/`endswith`/`wildcard`
  are case-insensitive, `equals` stays case-sensitive. A rule still needs at
  least one predicate. Older `1.0.0` rules (and header-less rules) are migrated
  deterministically in place on load — only the version field changes, since
  `matchers` is an omitted optional — so no stored or bundled rule becomes
  unreadable. `ApolloRuleList` is bumped to `1.1.0` to match; schema goldens and
  the catalog were regenerated and the superseded `1.0.0` schema files removed.
- The Sigma importer (`olympus apollo sigma-import` and the `/apollo` web page)
  now faithfully converts the widened subset: `|contains`/`|startswith`/
  `|endswith` modifiers, value lists (OR), `*`/`?` wildcards, and an `and` of
  selections with disjoint fields. It still refuses — with a specific reason —
  compound modifier chains, unsupported modifiers (`|re`, `|base64`, `|cidr`,
  ...), lists mixing wildcard and exact values, `or`/`not`/`1 of`/`all of`/
  aggregation conditions, and a field repeated across and-ed selections, rather
  than mistranslating them. The web result shows both conditions and matchers.

### Added — Sigma-import web page and realistic corpus test in Apollo (DET-1, partial)

- The Apollo web surface (`/apollo`) gains a **Sigma-import** paste form at CLI/Web parity
  with `olympus apollo sigma-import`: paste a Sigma rule, and the page converts the faithful
  exact-match subset into an Apollo rule (showing id, title, event type, severity, ATT&CK
  techniques and conditions) or refuses an unsupported rule (field modifier, value list,
  wildcard, multiple selections, compound condition) with a specific reason and HTTP 422 —
  never a silent mistranslation. CSRF-protected, offline, no rule pack required. Added a
  realistic Sigma **corpus** test (`tests/unit/test_apollo_sigma.py`): faithful rules convert
  with correct event type, severity and ATT&CK technique extraction; out-of-subset rules are
  each refused with their reason; ATT&CK coverage is the union of the faithful rules. Italian
  translations added. DET-1 stays PARTIAL; the residual for FEATURE_DONE is modifier/value-list/
  wildcard/multi-selection support, which requires evolving the published `olympus.apollo-rule`
  contract (1.0.0 → 1.1.0 with migration and an optional `matchers` field).

### Added — abuse.ch ThreatFox/URLhaus feed import in Metis (INTEL-1 complete)

- New `src/olympus/metis/abusech.py` and `olympus metis case threatfox-import` /
  `urlhaus-import` commands: import the abuse.ch ThreatFox (`get_iocs`: domains, URLs,
  `ip:port` endpoints → IP, file hashes) and URLhaus (malicious URLs) feed exports into a
  Metis case. The parsers are deterministic and offline (no live-server call in CI); they
  map the faithful subset onto exact `IndicatorType` values and **skip the rest with an
  explicit reason** — the same honesty boundary as the STIX and MISP importers — with
  deduplication. The commands reuse `CaseStore.add_indicators` and carry analyst-visible
  provenance. Italian translations added. Tests in `tests/unit/test_metis_abusech.py`
  (unit + CLI; 91% branch). This completes INTEL-1 (FEATURE_DONE): Argus IP reputation
  enrichment plus Metis CTI feed import.

### Added — IP reputation enrichment in Argus (INTEL-1, Argus side)

- New `olympus argus reputation` command and `src/olympus/argus/reputation.py`: enrich an
  observed IP with third-party reputation signals (GreyNoise Community, AbuseIPDB). The
  core is a pair of deterministic **offline** parsers producing a `ReputationObservation`
  each — every observation carries **explicit provenance** (the raw signal fields it was
  read from) and is an *observed* record. `aggregate_verdict` combines observations into a
  single `ReputationVerdict` that is explicitly a **derived hypothesis** (`derived=True`),
  taking the worst classification: a single source's "malicious" is never silently
  promoted to fact. Sources are injectable `ReputationSource` ports
  (`GreyNoiseCommunitySource` keyless, `AbuseIpdbSource` key-gated) wrapping the offline
  parsers over an injected HTTP client, so tests run offline; a small TTL `ReputationCache`
  (injectable clock) keeps repeated look-ups within rate limits. The command parses offline
  (`--greynoise`/`--abuseipdb`) or fetches live (`--fetch`), uses canonical exit codes, and
  has a `/argus` web paste form at CLI/Web parity. Results map onto the shared
  `Asset`(IP)/`Finding` contract (MEDIUM for malicious, LOW for suspicious). Italian
  translations added. Tests in `tests/unit/test_argus_reputation.py` (unit + contract + CLI
  + web, including cache hit/expiry; 91% branch). INTEL-1 is now PARTIAL; the residual for
  FEATURE_DONE is the abuse.ch (ThreatFox/URLhaus) CTI feed import into Metis.

### Added — passive data-breach exposure in Argus (OSINT-3)

- New `olympus argus breach` command and `src/olympus/argus/breach.py`: assess how an
  in-scope domain or e-mail is exposed in known data breaches — which breaches, when,
  and which *categories* of data — as a complement to the phone-exposure check. The
  core is a deterministic **offline** parser of a HIBP-style JSON array; a live,
  key-gated lookup is available through the injectable `BreachSource` port
  (`HibpBreachSource`), so tests stay offline with recorded doubles. Two invariants:
  (1) **no secrets** — only breach names, dates, aggregate counts and declared data-class
  *labels* (e.g. "Passwords") are kept, never a password, hash or leaked record, even
  from a hostile payload; (2) **observed vs hypothesis** — every returned breach is an
  observed record, never a promoted guess. The command parses `--input` offline or
  fetches live with `--fetch` (mutually exclusive), gates on the Argus domain scope
  (e-mails are validated on their domain part) and uses canonical exit codes; findings
  scale from INFO/LOW (present in breaches) to MEDIUM (credential-category exposure). A
  `/argus` web paste form is at CLI/Web parity and never echoes the submitted payload
  back. Results map onto the shared `Asset`/`Finding` contract. Italian translations
  added. Tests in `tests/unit/test_argus_breach.py` (unit + contract + CLI + web,
  including a no-secret-leak assertion; 97% branch).

### Added — passive web-archive URL discovery in Argus (OSINT-2)

- New `olympus argus archive` command and `src/olympus/argus/archive.py`: recover a
  domain's historical URLs from the Internet Archive's Wayback CDX index, to widen the
  authorised surface with old endpoints and parameters. The core is a deterministic
  **offline** parser of a CDX JSON response (detects the column layout — header,
  full default layout, or `fl=original` — filters to in-domain URLs, normalises
  scheme/host/port/path/query, deduplicates and sorts); a live fetch is available
  through the injectable `CdxClient` port (`WaybackCdxClient`, passive archive read,
  never a crawl), so tests stay offline with recorded responses. The command parses
  `--input` offline or fetches live with `--fetch` (mutually exclusive), gates on the
  Argus domain scope and uses canonical exit codes. A matching paste form on the
  `/argus` web page is at CLI/Web parity. Results map onto the shared `Asset`/`Finding`
  contract. Italian translations added. Tests in `tests/unit/test_argus_archive.py`
  (unit + contract + CLI + web; 93% branch).

### Added — passive ASN → announced-prefix mapping in Argus (OSINT-5)

- New `olympus argus asn` command and `src/olympus/argus/asn.py`: map an autonomous
  system number to the IP prefixes it announces, to size the authorised surface. The
  core is a deterministic **offline** parser of a RIPEstat `announced-prefixes` JSON
  payload (CIDR-validated with the standard library, deduplicated, IPv4-then-IPv6
  sorted); a live fetch is available through the injectable `AsnResolver` port
  (`RipeStatAsnResolver`, passive routing data, never a scan) so tests stay offline with
  recorded responses. The command parses `--input` offline or fetches live with
  `--fetch` (mutually exclusive), gates on an ASN allowlist (`asn_scope.py`, new
  `allowed_asns`/`excluded_asns` scope fields) and uses canonical exit codes. A matching
  paste form on the `/argus` web page is at CLI/Web parity. Results map onto the shared
  `Asset`/`Finding` contract and the Argus graph `ASN` entity. Italian translations added.
  Tests in `tests/unit/test_argus_asn.py` (unit + contract + CLI + web; 97%/81% branch).

### Added — passive published-file metadata extraction in Argus (OSINT-1)

- New `olympus argus metadata` command and `src/olympus/argus/metadata.py`: a
  deterministic, stdlib-only, **offline** parser that measures the metadata an
  organisation leaks through the files it publishes — PNG textual chunks
  (`tEXt`/`zTXt`/`iTXt`), JPEG Exif (make/model/software/datetime/artist/copyright and
  GPS coordinates), the PDF `/Info` dictionary, and OOXML `docProps` (creator,
  last-modified-by, application, company). Every parser is size- and depth-bounded and
  never touches the network or executes the file. Sensitive values (GPS, author/usernames,
  e-mails) are **redacted in logs** while the full bundle is written owner-only (`0o600`);
  results map onto the shared `Asset`/`Finding` contract (GPS → medium, author → low,
  software → info). The command gates on the `--source-url` host against the Argus domain
  scope and uses canonical exit codes. A matching upload form on the `/argus` web page
  shows only redacted tags and finding titles, at CLI/Web parity. Italian translations
  added for every new string. Tests in `tests/unit/test_argus_metadata.py`
  (unit + contract + CLI + web; 86% branch on the module).

### Added — live OpenCTI validation for the Metis CTI client (BLUE-3)

- New `labs/metis/opencti_lab.sh` + `labs/metis/opencti/server.py`: drive
  `olympus metis opencti pull` against a real, separate OpenCTI GraphQL endpoint
  process over the pinned HTTPS stack, and prove the live pull yields exactly the IOCs
  an offline `metis case stix-import` of the same bundle does. Validates real Relay
  pagination (`first`/`after`), the `updated_at` incremental cursor, `opencti://host`
  provenance, TLS verification, **exclusion of revoked indicators** (a revoked node is
  fetched but never mapped, so nodes > IOCs), and **fail-closed auth** (401 and a
  non-zero exit without the Bearer token). The token is generated at run time and
  never committed. Pinned by `tests/unit/test_metis_opencti_lab.py`. See
  `docs/verify/2026-12-28-blue3-opencti-live.md`. With this, all three BLUE-3 CTI
  connectors (TAXII 2.1, MISP, OpenCTI) are validated live over the pinned stack.

### Added — live MISP validation for the Metis CTI client (BLUE-3)

- New `labs/metis/misp_lab.sh` + `labs/metis/misp/server.py`: drive
  `olympus metis misp pull` against a real, separate MISP `/events/restSearch` server
  process over the pinned HTTPS stack, and prove the live pull yields exactly the IOCs
  an offline `metis case misp-import` of the same event does. Validates real
  pagination (`limit`/`page`), the `timestamp` incremental cursor, `misp://host`
  provenance, TLS verification, and **fail-closed auth** (the server returns 401 and
  the client exits non-zero when the mandatory `Authorization` key is absent). The API
  key is generated at run time and never committed. Pinned by
  `tests/unit/test_metis_misp_lab.py`. See `docs/verify/2026-12-28-blue3-misp-live.md`.
  OpenCTI live validation against a real server remains open (reachable via its native
  TAXII 2.1 collections, the already-validated path).

### Added — live TAXII 2.1 validation for the Metis CTI client (BLUE-3)

- New `labs/metis/taxii_lab.sh` + `labs/metis/taxii/server.py`: drive
  `olympus metis taxii poll` against a real, separate TAXII 2.1 server process over
  the pinned HTTPS stack, and prove the live poll yields exactly the IOCs an offline
  `metis case stix-import` of the same bundle does. Validates real pagination
  (`more`/`next`), the `added_after` incremental cursor, `taxii://host/collection`
  provenance, and TLS verification. Negative control: with the lab policy removed the
  poll is refused by the pinning guard (a private address resolves to a non-global
  address), so the lab target is reachable only because the policy declares its range.
  Pinned by `tests/unit/test_metis_taxii_lab.py`. See
  `docs/verify/2026-12-28-blue3-taxii-live.md`. MISP/OpenCTI live validation against
  real servers remains open.

### Added — WordPress lab for the `wpscan` engine (TOOLS-3 / QA-3)

- New `labs/wordpress/wp_lab.sh`: stands up a real, freshly-installed WordPress
  (MariaDB + `wordpress`, installed with `wp-cli`) on an `--internal` Docker network
  and drives `wpscan` against it through the existing engagement-signed runner
  (`labs/l3/run_engagement.sh`), producing signed evidence. Credentials are generated
  at run time and never committed; the target never routes off the machine. Pinned by
  `tests/unit/test_wordpress_lab.py`.
- `wpscan` is confirmed functional in the canonical scanner image (the `docker-build`
  smoke test runs its `presence_probe` and is green on HEAD). The signed *live-tested*
  promotion is blocked only in the restricted session network (the Debian scanner
  image cannot be rebuilt — `deb.debian.org` is not allowlisted — and `wpscan 4.2.1`
  requires Ruby ≥ 3.3). See `docs/verify/2026-12-28-wordpress-wpscan.md`.

### Added — OWASP ZAP as a first-class API/daemon engine (QA-3)

- New subsystem `src/olympus/themis/api_engines/`: `ApiScanEngine` (the scope-safe HTTP
  execution spine), `ZapScanEngine` (the ZAP REST conversation), a bounded `urllib`
  transport, and a manifest-gated registry. It reuses the subprocess adapters'
  security spine — explicit `--i-am-authorized`, the live-enable gate, and defensive
  scope + SSRF validation of the target before ZAP is asked to fetch it — and maps
  ZAP alerts onto the shared `Finding` contract (risk→severity, confidence, `CWE-*`).
- New command `olympus themis api-scan` (sibling of `olympus themis run`) with the
  same explicit states and `olympus.themis-result` document; the API key is read only
  from `THEMIS_ZAP_API_KEY`, never a flag.
- A real `olympus themis api-scan zap` run against the L3 target produced 44 findings
  (reflected/DOM XSS, SQL injection, OS command injection); the signed result is in
  `docs/verify/2026-12-28-api-zap-olympus/`. The other four API engines are declared
  but report an honest "not implemented" error. ZAP's manifest keeps `adapter = None`.

### Added — API/daemon engine lab: OWASP ZAP over its REST API (QA-3)

- `labs/api/zap_lab.sh` stands the ZAP daemon up on a scope-only `--internal`
  network with the L3 target and drives it end to end through its REST API with a
  standard-library client (`labs/api/zap_scan.py`) — the same URL + API-key contract
  (`THEMIS_ZAP_URL`/`THEMIS_ZAP_API_KEY`) a future adapter will use. ZAP 2.17.1
  reported 44 alerts including reflected/DOM XSS, SQL injection and OS command
  injection; the signed record is in `docs/verify/2026-12-28-api-zap/`. Olympus does
  not yet ship a ZAP adapter — this is groundwork, not an integration.

### Added — Real resource measurements for fourteen engines (TOOLS-5, TOOLS-4.3)

- `labs/l3/measure.sh` runs each engine binary with its adapter's real argv against
  the L3 target, under `RLIMIT_AS = 2 GiB`, and records wall time and peak resident
  memory (`getrusage`). Fourteen engines moved from estimated to **measured**
  (`reviewed = true` with `[adapter.measurement]` and `min_resident_bytes`); 15 of 16
  adapters are now measured. `wpscan` stays an estimate (needs a real WordPress + token).

### Added — Scanner egress confinement proven in a closed lab (SEC-3)

- A signed lab proof (`labs/l3/egress_probe.sh`) shows the hardened scanner
  container, on a scope-only `--internal` network, reaches the in-scope target
  but cannot egress to any off-scope host (public or private) and has no default
  route. Evidence is committed under `docs/verify/2026-12-28-l3-egress/`, and
  `olympus themis doctor` now reports egress posture as `sandbox:egress`. A
  per-engagement egress allowlist for external engagements remains tracked.

### Added — Three more scanners proven against a live target (QA-3, TOOLS-3)

- A reproducible L3 lab (`labs/l3/run_all.sh`, a deliberately-vulnerable target and versioned
  expectations) runs every engine live inside the hardened container and fails unless each one
  finds the weakness that is really there. It promoted `whatweb`, `wapiti` and `testssl` from
  offline-tested to live-tested, with signed evidence committed under
  `docs/verify/2026-12-28-l3-engagement/`. Fifteen of the sixteen adapters are now live-tested.

### Fixed — Scanner adapters that failed on real output

- `whatweb` ran with `--quiet`, which silences its own fingerprint line, so a live scan found
  nothing; the flag is dropped.
- `testssl` could not run live at all: it refuses to write JSON to a non-empty `/dev/stdout`. The
  report now goes to stderr, and the parser reads it there and tolerates a trailing human line.
- `wapiti` appends a line after its JSON report; the parser now decodes only the report object.
- `nikto` ignored a non-default port given in the URL and now honours it, adding TLS for `https`.
- Themis refuses to overwrite existing signed evidence before a scan starts, not after, so a
  target is never scanned for a record that cannot be kept.

### Security — Known vulnerabilities in the Ruby and Go engines (TOOLS-4.6)

- CI now examines the Ruby and Go engines too, and publishes the list of every component of the
  scanner image. The first audit found 17 published vulnerabilities in the gems of WhatWeb
  (`addressable`) and WPScan (`uri`), and 61 in the libraries inside Nuclei, httpx, Katana,
  subfinder and Dalfox (counted for each engine). The engines keep their versions and now use fixed libraries. One waiver,
  with an expiry date, covers a retired package that has no fixed release.

### Fixed — Tests on Safari's engine (QA-6)

- The browser tests never completed on WebKit: Safari keeps no `Secure` cookie over plain HTTP,
  not even on this computer. They now use HTTPS and pass on Chromium, Firefox and WebKit. The Web
  guide explains the symptom.

### Fixed — The header on the narrowest phones (QA-6)

- At 320 px with a font wider than Inter the header no longer takes two rows.

### Added — A local environment for automatic and manual tests (QA-7)

- `python3 scripts/local_env.py start` serves the Web UI, the API and a worker over synthetic
  data, on this computer only; `test` runs every suite and names those it could not run; `reset`
  deletes the data.
- The [manual tests](docs/manual-testing.md) list what a person must check, with the expected
  result, in both languages.

### Fixed — Defects found by using the local environment (QA-7)

- The API and the Web UI started together on a new database no longer fail now and then.
- The preview of a new assessment refuses a target outside the scope and says why, instead of
  offering to launch it.
- A job whose tool never started now says "Nothing was scanned", not that the scan ran.
- The `httpx` command of the Python library is no longer listed as a ready scanner.
- Incidents, engagements, findings, evidence and reports show times to the second, in UTC.
- The Hermes results name the fingerprint column correctly in Italian.

### Fixed — Error answers and narrow pages (QA-5, QA-6)

- An HTTP error answer now releases its connection at once, in every client of Olympus.
- With large text spacing and a wide font, the page bar wraps on a 320-pixel page instead of
  making the page scroll sideways.

### Added — The command line in Italian (I18N-2)

- With `OLYMPUS_LANGUAGE=it`, the help, usage errors, tables' titles and messages of every
  command are in Italian. English stays the default. Command and option names, JSON output and
  exit codes are the same in both languages.
- The terminal interface shows the descriptions of commands and options in its own language,
  and the commands that it runs answer in that language.

### Added — Which engine found it (EXPL-1)

- The explanation of a finding can name the engine, its version, its data, the redacted
  command and the evidence digest. They come only from signed run evidence that verifies and
  belongs to the same job; otherwise the explanation says that they are unknown.
- Open a finding from a job page, call
  `/api/v1/jobs/{job_id}/findings/{finding_id}/explanation`, or pass `--engine-evidence` and
  `--evidence-public-key` to `olympus vulcan explain`. The Web explanation now also lists what
  would confirm the finding.
- `olympus.finding-explanation` and `olympus.finding-explanations` move to 1.2.0 (new optional
  `run`).

### Fixed — Concurrent finding decisions (PERF-1)

- With several processes writing at once, some finding decisions were refused with "could not
  allocate a unique transition id". The id is now read under the write lock. An append also no
  longer slows down as the log grows: 0.12 ms instead of 51 ms on 80,000 decisions.

### Changed — Shorter README and control plane guide (DOCS-5)

- The README fits in 200 lines, in English and Italian; how to run the API, the web interface
  and the workers moves to a new guide in both languages, `docs/control-plane.md`.
- `upgrade.md`, a historical record, moves to `docs/archive/`.

### Fixed — Damaged stores and high contrast (QA-5, QA-6)

- A store that cannot be opened, because it is damaged or newer than this version, no longer
  leaves its database connection open.
- In high contrast mode buttons keep their edge and the menu keeps the mark of the current
  page. Long titles no longer stretch the page when the reader widens the text.

### Changed — Faster start (PERF-2)

- The command line imports a tool only when it is used: `olympus --help` takes about 0.3
  seconds instead of 1.1 on the same machine. Output is unchanged.

### Fixed — Report provenance of URL targets (TOOLS-4.2)

- A report refused the signed manifest of any scan of a URL, for the same reason fixed in the
  manifest itself. Both now use one check.

### Added — Recurring scans (VAL-1, WEB-7)

- `olympus themis schedules`, the **Schedules** page and `/api/v1/schedules` repeat jobs that
  were already authorized, at an interval and until an end date, and compare the complete
  runs: new, reappeared, persistent and resolved findings. The worker queues each run and
  applies every ordinary check; a refused run pauses the schedule.
- New contracts: `olympus.scan-schedule` and `olympus.scan-schedule-list` 1.0.0.
- **Upgrade:** the job database moves to version 5 on first start. Take a copy with
  `olympus themis jobs backup` first: older releases cannot open it.
- Signed evidence of real authorized scans is committed for httpx and nuclei (TOOLS-4.2).

### Security — A signed manifest is matched by host (TOOLS-4.2)

- The engagement manifest compared a whole URL with its host names. Every engine that takes a
  URL was refused, and an address that merely ended with an allowed name, such as
  `https://elsewhere/#www.example.com`, was accepted by this check (the separate scope file
  still refused it). URLs are now matched by their host, and never with credentials.

### Fixed — Engine versions behind a logo or a warning (TOOLS-4.2)

- Signed evidence and the presence check read only the first line of the version output: for
  httpx a piece of its logo, for nuclei a warning. They now find the line with the version.

### Added — The HTTP surface as a versioned contract, and module rings (ARCH-4, ARCH-2)

- `docs/api-surface.json` (`olympus.api-surface` 1.0.0) lists every API operation and Web page
  with its scope and contracts, and binds each page to its API operation. The API reference
  now shows the scope of each endpoint.
- ADR-013 gives every module a ring; a test reads all imports and fails when one points
  outwards or when a new module reaches the network, a process or a database.

### Added — Engine updates, three diagnostic levels and a reproducible scanner image (TOOLS-4.2, TOOLS-4.6, TOOLS-5)

- `olympus engines check-updates` asks GitHub, PyPI and RubyGems about every pin: whether it is
  still published, still at the pinned commit, and whether a newer release is allowed.
- `olympus engines update <name> --to <release>` shows the exact change of the manifest and of
  the scanner image; `--apply` writes it.
- `olympus engines doctor` reports presence, startup and real authorized scan apart, names a
  missing Perl module, and refuses a host where no engine can run. **Upgrade:** its JSON
  contract, `olympus.engine-doctor`, moves to 2.0.0 (new `host` section and level fields).
- The scanner image uses Python 3.12, ships nikto, installs the Python and Ruby engines only
  from hash locks (`docker/locks/`) and has no compiler. CI audits the Python locks.
- Engines updated: httpx 1.13.1, katana 1.9.0, subfinder 2.17.0, sqlmap 1.10.12,
  wapiti 3.3.8, wpscan 4.2.1.

### Fixed — Vulnerable dependency in the scanner image (TOOLS-4.6)

- dirsearch pulled in `cryptography` 47.0.0, which has published vulnerabilities; the image now
  installs a fixed release.

### Added — A queue with a limit, safe interruptions and engine profiles (API-3, TOOLS-4.3, WEB-6)

- At most `THEMIS_MAX_QUEUED_JOBS` jobs may wait (default 1000). Past the limit the API and
  the Web answer 503 with `Retry-After` and the CLI exits with 6; nothing is stored.
- A worker lost before it contacted the target no longer uses up the attempt of its job.
- `--engine-profile` and `--timeout` for jobs, `engine_profile` and `timeout_seconds` in the
  API, and both in the Web form. First profile: `quick` for nuclei.
- Before a live run Olympus compares the reviewed memory and the temporary space with what is
  free, and refuses a run the host could not finish.
- **Upgrade:** the job database moves to version 4 and `olympus.themis-job` and
  `olympus.themis-job-list` to 4.0.0, with an automatic migration. An older release refuses
  the upgraded database: run `olympus themis jobs backup` first.

### Changed — Smaller modules, same behaviour (ARCH-5)

- The web control plane is split into nine page areas over one shared context, and the
  `olympus themis` commands into ten modules. Addresses, permissions, commands, options and
  help text do not change. Code that imported private names from `olympus.themis.web` or
  `olympus.integrations.cli` must use the new modules.

### Added — Guided assessment to the end (WEB-5, WEB-6, WEB-8)

- The page of a finished job lists its findings by risk and downloads its report in HTML,
  PDF, Markdown, JSON, CSV or SARIF (`GET /jobs/{job_id}/report`, with the `jobs:read`
  and `findings:read` scopes). A report of a partial job says so in its heading.
- Every page of the path shows its four steps, and the outcome comes before the details.
- An invalid request names the fields to correct and the form keeps what was typed.
- The overview starts from recent jobs and hides the states without jobs.
- New accessibility and usability review, in English and Italian.

### Added — English and Italian (I18N-1, DEMO-4, DOCS-3)

- **Web interface:** every page, form, message and downloaded HTML, Markdown or PDF
  report is available in English and Italian. The first visit follows the browser; the
  button in the header changes the language and remembers it. The API, JSON, CSV and
  SARIF stay unchanged.
- **Terminal interface:** `olympus ui --language it`, or `OLYMPUS_LANGUAGE=it`, shows it in
  Italian. English stays the default.
- **Public demo:** English at `/`, Italian at `/it`, with a new first page that says who
  Olympus is for, a description and a preview image for shared links, one notice per page
  and tables that scroll inside the page on a phone.
- **Documentation:** installation, configuration, terminal interface and a new Web user
  guide in both languages. Every page declares the language it is written in.

### Fixed

- The links of the online documentation index returned 404, because the host serves that
  page without a final slash.
- Exported HTML reports adapt to phone screens.

### Security — scope exclusions and sign-in (SEC-7, SEC-8, SEC-9, SEC-10)

- **Scope exclusions (SEC-10):** Helios and Artemis now enforce `excluded_networks`;
  both ignored it, so an excluded address inside an allowed network was authorized.
  A misspelled or non-list `allowed_*`/`excluded_*` field is refused by Argus, Helios
  and Artemis instead of being skipped. Files with other descriptive fields still load.
- **Sign-in (SEC-7):** failed sign-ins are limited per origin. Previously 60 attempts a
  minute from anyone locked every operator out. `--trusted-proxy` identifies clients
  behind a declared reverse proxy.
- **Web responses (SEC-9):** `Permissions-Policy` on every response, HSTS over HTTPS and
  a separate per-identity limit on reads.
- **Supply chain (SEC-8):** CI audits every installable extra, workflow actions are
  pinned to commit SHAs and Dependabot proposes updates. CVE-2026-137940 (Pillow, no
  fix available, code path unused) is waived until 2027-02-25.

### Added

- **`olympus scope` (CLI-2):** `init` writes a checked scope file for any module,
  `validate` checks one offline and `list` shows a working example for each.

### Changed

- **Web UI (WEB-11, WEB-12):** the 22-link bar is a menu of five groups that lists only
  the pages the identity may open and folds on phones. Light and dark themes, full-width
  forms, readable status names and one shared palette for the web UI, the
  documentation and the demo.
- Job state "Partial — nothing ran" reads "Partial coverage": some checks did run.
- An invalid or missing Themis scope file exits `2` (usage) with a plain message; it
  exited `6` and printed Python validation records.
- `docs/reference.md` states the actual licence, GPL-3.0-only; it described MIT.

### Fixed — repository analysis of 2026-12-27

- **Themis Web (SEC-6):** signing out now revokes the session on the server. A copied
  cookie previously kept working until its eight-hour expiry.
- **Themis Web (WEB-10):** an identity without `jobs:read` lands on `/tools` after
  sign-in instead of an error page whose only link led back to it. The assessment
  preview and Smart Scan planning forms now honour the per-identity rate limit.
- **Exit codes (CLI-1) — behaviour change:** Argus `scan`, `fronting`, `myip`, `web`,
  `dns` and `whois`, and the Themis API client, exit `6` (failed) when the network or
  a provider is unreachable. They returned `4`, which is documented as "authorization
  missing". Scripts that branch on `4` for network failures must use `6`.
- **CI (CI-1):** the documentation link checker accepts explicit `<a id="…">` anchors.
- **Docs (DOCS-6):** both READMEs list every module, the full exit-code table, scanner
  maturity and the Themis scope format.

### Added — TOOLS-4.5: evidenze firmate condivise e verificabili su tutti i percorsi live

- Il contratto `olympus.engine-run-evidence` 1.0.0 è ora prodotto dallo stesso servizio per
  `themis run`, worker persistenti (quindi job avviati da API e Web) e step Themis di Athena.
  Ogni retry usa una coppia immutabile `<job_id>.attempt-N.json` + `.sig`: una nuova consegna non
  duplica né sovrascrive l'evidenza di un tentativo precedente. I percorsi live pubblici rifiutano
  l'esecuzione prima dello scanner se directory o signer non sono configurati; un run rifiutato non
  genera una falsa evidenza di esecuzione.
- API e Web accettano una directory canonica e una chiave pubblica Ed25519 pinnata. Il nuovo
  `GET /api/v1/jobs/{job_id}/evidence` restituisce il contratto verificato
  `olympus.engine-run-evidence-verification` 1.0.0; la pagina job mostra firma, digest e dati del run.
  Evidenza terminale assente, alterata, firmata da una chiave diversa o legata a un altro job è un
  errore d'integrità esplicito, mai un successo silenzioso.
- Nuovo verificatore unico `olympus engines verify-evidence PATH --public-key KEY`, riusato anche
  dall'API. Manifesto e firma sono create-only con scrittura atomica; i target esistenti e i symlink
  sono rifiutati. Athena propaga un receipt con `run_id` e SHA-256 dell'evidenza.
- Test di parità, alterazione, chiave diversa, retry, binding al job e fail-closed coprono CLI,
  worker, API, Web e Athena; schema catalog, OpenAPI e riferimenti CLI/API aggiornati.

### Added — TOOLS-4.1: parità Web/TUI del preflight degradato

- La pagina Web `/tools` espone ora il preflight engine condiviso e offline: baseline mandatory,
  engine governato opzionale da selezionare, opt-in `allow_missing` e resa distinta dei verdetti
  `ready` (exit 0), `degraded` (exit 5, copertura incompleta) e `blocking` (exit 8). L'interfaccia
  consuma il contratto `olympus.engine-preflight` 1.1.0; non riclassifica gli esiti e non esegue
  traffico verso target. Un nome engine manipolato fuori registry è rifiutato prima dell'ispezione.
- La TUI include il gruppo CLI `engines`; `--allow-missing-engines` è derivato dallo stesso schema
  Typer/Click e richiede una conferma dedicata prima di avviare il comando. Il testo esplicita che
  solo dipendenze opzionali possono degradare, mentre mandatory ed engine nominati restano bloccanti,
  e che l'esito tollerato è sempre parziale/exit 5. Regressioni Web/TUI e documentazione aggiornate.

### Fixed — TOOLS-4.1: `--allow-missing-engines` non waiva più un engine nominato

- Correzione di correttezza: l'opt-in `allow_missing` partizionava a `degraded` **qualsiasi**
  engine non-mandatory, incluso lo scanner/engine **nominato esplicitamente** dal chiamante
  (`?scanner=`, `--engine`). Il requisito TOOLS-4.1 è che *«l'engine nominato esplicitamente è
  sempre richiesto»*: ora `preflight(..., allow_missing=True)` tratta `mandatory ∪ {nominati}`
  come sempre **blocking**, e degrada **solo** le dipendenze opzionali tirate implicitamente da
  un comando (`required_for_commands`). Oggi nessun manifest dichiara `required_for_commands`,
  quindi in pratica `allow_missing` non degrada nulla finché una tale dipendenza non esiste.
  Test aggiornati/aggiunti in `tests/unit/test_engine_preflight.py` (named/mandatory sempre
  bloccanti; dipendenza opzionale sintetica → `degraded`/exit 5) e `tests/unit/test_themis_api.py`.

### Added — TOOLS-4.2 L3: runner engagement-signed per la promozione formale

- `labs/l3/run_engagement.sh`: esegue `nmap` **live** nel container indurito (`docker/Dockerfile.scanners`)
  autorizzato da un **manifest di engagement firmato** (chiave Ed25519 dell'approver, via
  `olympus.core.signing` / `olympus.engagements.manifest`) invece che da una lab-policy usa-e-getta, e
  **firma l'evidenza** — la provenance *manifest-bound* richiesta dalla promozione formale a *live-tested*
  (TOOLS-4.2 L3 / QA-3). Stessi flag d'isolamento di `require_scanner_isolation()`; chiave approver e chiave
  evidenza generate a run time (mai nel repo: si committano solo l'evidenza firmata e la chiave pubblica).
- Catena firma→ricarica→`authorize_and_save_manifest` validata offline (identica al percorso del CLI
  `themis run --signed-manifest`); guardia anti-regressione `tests/unit/test_l3_engagement_lab.py`
  (sintassi bash, flag d'isolamento, opzioni signed-manifest/evidence, assenza di lab-policy e di chiavi
  committate). httpx/nuclei (che scansionano URL) restano sulla via `labs/l3/run.sh` lab-policy.

### Verified — TOOLS-4.2 L3: `nmap` promosso a *live-tested* con evidenza committata

- Il runner `labs/l3/run_engagement.sh` è stato eseguito su un bersaglio autorizzato (lab Docker ARM,
  `172.18.0.2`): scansione `nmap` **reale** (`state=live`, exit 0, TCP 80/nginx 1.31.9), autorizzata dal
  **manifest di engagement firmato** (`lab_policy_sha256 = null`), con **evidenza firmata Ed25519
  pin-verificabile** (`olympus.engine-run-evidence` 1.0.0). Firma verificata con `verify_signed` (valida e
  chiave combaciante con la pubblica committata). Record e procedura in
  `docs/verify/2026-11-22-nmap-l3-engagement.md` (+ `nmap-engagement-evidence.json`, `.sig`,
  `evidence_pub.pem`); dichiarazione L3 per-engine in `docs/engines/INVENTORY.md`.

### Fixed — `labs/l3/run_engagement.sh` reso eseguibile su una VM pulita

- Portabilità del runner (tre difetti trovati eseguendolo su una VM lab senza olympus nell'host):
  generazione del manifest firmato **dentro l'immagine scanner** (`--entrypoint python3`, l'host non
  installa olympus); `--scope` versionato `olympus.themis-scope` passato a `themis run` (sempre richiesto,
  e sufficiente ad autorizzare l'IP privato via `resolve_and_validate`, senza lab-policy); evidenza resa
  **leggibile** all'operatore (container usa-e-getta senza rete, come l'uid proprietario 10001, `chmod a+r`
  solo sui file di evidenza) e **pin-verificabile** (export della chiave pubblica `evidence_pub.pem`);
  l'exit code *findings-aware* di `themis run` (1 = trovati, 5 = parziale) è ora tollerato così `set -e`
  non salta read-back ed evidenza. Guardie estese in `tests/unit/test_l3_engagement_lab.py`.

### Added — TOOLS-4.1 (P0): parità API di allow-missing/degraded

- `GET /api/v1/engines/preflight?allow_missing=true` propaga l'opt-in (`preflight_for_scanner(...,
  allow_missing=...)`); il report `olympus.engine-preflight` 1.1.0 ritorna `degraded`. Un engine opzionale
  mancante → `degraded`; i mandatory restano `blocking` (exit 8). Test in `tests/unit/test_themis_api.py`;
  OpenAPI golden + api-reference rigenerati. Restano la parità Web/TUI e la verifica lab.

### Added — TOOLS-4.1 (P0): `engines preflight --allow-missing-engines` (opzionali → degraded)

- `preflight(..., allow_missing=True)` + flag CLI `olympus engines preflight --allow-missing-engines`:
  un engine **opzionale** mancante è tollerato come **`degraded`** (exit 5) invece di bloccare; un engine
  **mandatory** (nmap/nuclei/httpx) blocca **sempre** (exit 8), mai waivato. Il verdetto espone ora
  `degraded` e il contratto pubblicato `olympus.engine-preflight` passa a **1.1.0** (additivo: campo
  `degraded`; golden schema, catalogo, OpenAPI, api-reference e cli-reference rigenerati). Test in
  `tests/unit/test_engine_preflight.py`. Resta la parità cross-interfaccia (TUI/API/Web) + verifica lab.

### Documented — TOOLS-4.4 (P0) chiuso: tabella unica di classificazione degli output

- Consolidata in `docs/run-status.md` la **tabella unica di corrispondenza** della grammatica d'output
  degli adapter (rumore noto→ignora / errore noto→`failed` / record non riconosciuto/malformato/troncato→
  `partial` con conteggio / record valido→`clean`/`findings`), con gli invarianti "unknown mai `clean`" e
  "output innocuo mai falso-fallimento" e lo stato di migrazione (13 adapter migrati; `dirsearch`/`arjun`/
  `xsstrike` esclusi con motivazione). L'implementazione e l'accettazione (corpus di fixture + fuzz del
  classificatore + ~39 test per-adapter + contract test golden) erano già presenti: questo chiude **TOOLS-4.4**
  fornendo l'ultimo artefatto del requisito, la tabella documentata.

### Added — AI-1: core di orchestrazione multi-agente (dietro feature flag)

- Nuovo `olympus.ai.orchestrator.Orchestrator`: task-graph con dipendenze (ordine topologico; cicli e
  dipendenze sconosciute rifiutati) e **matrice di gating DEC-14** — observe/analyze autonome; active richiede
  l'autorizzazione dell'autorità; destructive richiede **approvazione umana + autorità**. L'orchestratore
  **non esegue mai direttamente**: delega a una porta `ExecutionAuthority` iniettabile (Themis in produzione),
  quindi **nessuna esecuzione fuori da Themis**. Fail-closed (azione negata → rifiutata, dipendenti skippati),
  ogni passo con provenienza nel trail, inerte a flag off. Porte iniettabili → test offline
  `tests/unit/test_ai_orchestrator.py`. **Resta:** componenti pieni (Planner/Coordinator/Verifier/Memory,
  checkpoint/budget) e cablaggio all'autorità Themis viva (`API-3`).

### Added — AI-2: Model Router (fondamenta, dietro feature flag)

- Nuovo package opzionale `olympus.ai` con `router.ModelRouter`, **off di default** (`OLYMPUS_AI_ENABLED`):
  a flag spento ogni chiamata è un `RouterDisabledError` deterministico (ADR-011, invariante "AI off → Olympus
  invariato"). Provider come **porta iniettabile**; `DeterministicLocalProvider` offline garantisce il path
  locale e il fallback deterministico. **Egress esterno solo opt-in** (`allow_external` + `external=True`);
  senza opt-in il provider esterno non è mai chiamato (nessun dato esce) e, quando consentito, il prompt è
  **redatto** (IPv4/email/target) prima dell'egress (DEC-13 / DATA-3). `Budget` token+chiamate fail-closed.
  Nessun I/O di rete nel router (provider iniettabili) → test offline `tests/unit/test_ai_router.py`. Doc
  `docs/ai.md`. **Resta:** adapter per un runtime LLM locale reale e cablaggio in `AI-1`.

### Changed — Registro decisioni: DEC già risolte dall'implementazione

- Registrate come **decise** (con puntatore all'implementazione) le decisioni del registro già incarnate dal
  codice/doc: `DEC-3` (evidenza per-run firmata + custody Minerva verificabile, chiavi da env, run non firmati
  rifiutati), `DEC-7` (spiegabilità come documento separato `olympus.finding-explanation`), `DEC-10`
  (`docs/engines/INVENTORY.md` fonte di verità L1/L2/L3), `DEC-11` (smoke + `doctor --strict` coesistono nel
  gate SEC-4.4). `DEC-4`/`DEC-5`/`DEC-8` annotate come **differite** con il motivo (dipendenze `TOOLS-4.3`,
  build immagine, `API-3`).

### Added — Decisioni esplicite AI (ADR-012: DEC-13/14/16)

- [ADR-012](docs/architecture/adr-012-ai-foundations-decisions.md) risolve le decisioni esplicite
  mature del track AI, dentro il frame di ADR-011: **DEC-13** model router (modelli **locali di default**,
  provider esterni opt-in per-engagement dietro egress gated+redatto per la policy DATA-3, budget/provenance,
  refusal deterministico senza provider); **DEC-14** matrice di gating dell'autonomia per classe di azione
  (observe/analyze autonome; active/live con manifest firmato + `--i-am-authorized`; distruttive con
  approvazione umana obbligatoria; mai bypass dell'autorità Themis); **DEC-16** eval harness deterministico,
  riproducibile e offline (riuso `athena.purple`/Apollo/Vulcan su `labs/mars`), "miglioramento" = delta
  misurato vs baseline con evidenza firmata, nessun apprendimento opaco. **DEC-15** (storage Fact Graph)
  **differito** (dipende da `CORR-1`/`DEC-6`). Registro decisioni e indice ADR aggiornati; `DEC-9`→ADR-010,
  `DEC-12`→ADR-011 registrati. Nessun codice AI: gli ADR non autorizzano implementazione.

### Added — DATA-3: policy di sistema di retention/privacy + custody verificabile

- Nuovo `olympus.minerva.governance`: **una** policy di sistema eseguibile (`SYSTEM_POLICY`) che registra
  ogni classe di dato sensibile (`engine-evidence`, `finding-history`, `scanner-output`, `job-records`,
  `audit-trail`) con una regola di retention **limitata**, una classificazione **privacy** e il modo di
  enforcement. `apply_retention` riusa `core.retention.prune_paths` (stesso secure-delete); le classi
  gestite dallo store/log rifiutano il prune con un puntatore allo strumento corretto. **Storicizzazione
  evidenze con catena di custodia verificabile**: `engine-evidence` è tracciata nel ledger firmato Ed25519
  di Minerva; `verify_custody` riusa `custody.inspect_ledger` per confermare che la catena è
  evidence-anchored e, se firmata, valida. CLI `olympus minerva governance-policy|governance-apply|
  governance-verify-custody`; policy di record in `docs/data-governance.md`; test in
  `tests/unit/test_governance.py`. Chiude **DATA-3**.

### Added — TECH-2 & AI-0: ADR di decisione (stack frontend; audit layer AI)

- **TECH-2** chiuso con [ADR-010](docs/architecture/adr-010-frontend-stack.md): control plane
  server-rendered (HTMX/SSE, ADR-007) come default; **SvelteKit** scelto per il frontend split davanti al
  BFF quando serve interattività SPA, con invarianti CSP/pinning/no-secret-client vincolanti.
- **AI-0** chiuso con [ADR-011](docs/architecture/adr-011-ai-layer-audit.md): audit architetturale +
  gap analysis + matrice licenze (Olympus GPL-3.0 ↔ Sapper-v2 MIT: compatibile). Decisione per-meccanismo
  (riusa/reimplementa/scarta), niente fork, layer AI opzionale e off di default. Precede qualunque codice AI.
- Indice ADR aggiornato in `docs/architecture/README.md`.

### Added — DEPLOY-3: BFF serverless proxy (scaffolding) per il deploy split

- Nuovi `api/bff.py` (handler Vercel) e `api/_bff.py` (logica): **backend-for-frontend**, un
  **forwarder HTTP puro** verso l'unico backend configurato. Nessun import di `olympus`, nessun
  `subprocess` — **nessuno scanner gira su Vercel** (verificato via AST in `tests/unit/test_bff.py`).
  Sicurezza: backend solo da `OLYMPUS_BACKEND_URL` **https**; niente SSRF — il client non fornisce
  URL né path, nomina una **rotta** e il path in uscita è una costante in `ROUTES` (nessun dato di
  richiesta nell'URL); **allowlist fail-closed** (solo rotte read-only `GET`/`HEAD`), timeout,
  redirect non seguiti, header hop-by-hop e cookie rimossi, fail-closed `503` senza backend. Routing
  `vercel.json`: `/bff/<rotta>` → `/api/bff?p=<rotta>`. Guida di deploy split in `docs/deploy-split.md`
  (avanza anche `DOCS-2`). Il deploy reale dipende da `DEPLOY-2` (backend container).

### Added — DOCS-3: sito doc statico bilingue da docs/

- Nuovo `scripts/build_docs_site.py`: genera un sito di documentazione statico e autoconsistente
  sotto `public/docs/` da ogni `docs/**/*.md`. Rendering **server-side, offline, senza dipendenze**
  (renderer Markdown→HTML dedicato), imposto dalla **CSP severa** di `public/` (nessuno
  script/asset remoto). Chrome e landing **bilingui IT/EN**; i corpi dei doc restano nella lingua
  originale. I link `*.md` tra doc → `*.html` (navigazione statica); i link a file fuori da `docs/`
  → URL GitHub `blob/main`. Servito da Vercel (`public/`) e, opzionalmente, da GitHub Pages via il
  nuovo workflow **passivo** `.github/workflows/docs-site.yml` (deploy solo con
  `PUBLISH_DOCS_SITE == 'true'` + environment protetto `github-pages`). Gate anti-drift
  `--check` + `tests/unit/test_docs_site.py`.

### Added — SEC-4.4: gate di pubblicazione dell'immagine scanner (chiude SEC-4)

- Nuovo workflow `.github/workflows/publish-scanner-image.yml`: l'immagine scanner non è
  pubblicabile se non è stata **validata** (build + `scripts/smoke_scanner_image.py` +
  `olympus engines doctor --strict`) sulla **stessa** immagine nello stesso run. **Passivo di
  default** (solo tag `v*.*.*` o dispatch; mai PR/branch); il job `publish` **dipende** da
  `validate` (un'immagine non validata non raggiunge il registry) e richiede in più la variabile
  owner `PUBLISH_SCANNER_IMAGE == "true"` e l'approvazione dell'environment protetto
  `publish-scanner-image`; pubblica per **digest** su GHCR, **keyless** (solo `GITHUB_TOKEN`
  effimero, nessun segreto di registry). Proprietà verificate offline in
  `tests/unit/test_publish_workflow.py`. Con questo **SEC-4 è chiuso** (4.1–4.5 completi). La
  pubblicazione reale resta spenta finché l'owner non attiva switch + environment.

### Verified — SEC-4.5: prima release firmata provata end-to-end

- La prima release firmata (tag `v0.2.0_on_publish` a `eec75be`, workflow `release` success) ha allegato
  wheel, sdist, SBOM CycloneDX e provenance SLSA, ciascuno con bundle Sigstore. `cosign verify-blob`
  (wheel e sdist) e `cosign verify-blob-attestation --type slsaprovenance` (wheel) danno **Verified OK**
  contro l'identità OIDC del workflow e il generator SLSA; lo sha256 del wheel combacia col subject
  firmato. Evidenza committata in `docs/verify/2026-11-22-release-signing.md`. SEC-4.5 (firma) chiuso;
  PyPI resta spento, le immagini container restano gate di SEC-4.4.

## [0.2.0] - 2026-11-22

First tagged, signed release (`SEC-4.5`): the artifacts below are built, SLSA-
provenanced and Cosign-keyless-signed by `.github/workflows/release.yml` on the
`v0.2.0` tag and attached to the GitHub Release.

### Added — ARCH-4: pubblicazione nel catalogo dei contratti-envelope API per-tool

- I **13 envelope di risposta API per-tool** finora solo versionati sono ora **pubblicati** nel catalogo
  JSON Schema (`olympus.schema_catalog.PUBLISHED_CONTRACTS`): `olympus.metis-extraction`,
  `olympus.apollo-evaluation`, `olympus.apollo-rule-list`, `olympus.minerva-ledger-verification`,
  `olympus.athena-profile-list`, `olympus.athena-plan`, `olympus.argus-ct-subdomains`,
  `olympus.artemis-fingerprint`, `olympus.helios-service-identification`, `olympus.hermes-secret-scan`,
  `olympus.proteus-campaign-validation`, `olympus.themis-engagement-list`, `olympus.themis-job-list`.
  Ogni identità che un client può pinnare ha ora uno schema pubblicato e versionato (golden in
  `schemas/contracts/…`; catalogo da 33 a **46** contratti).
- Il gate di superficie `tests/contract/test_ui_api_contract_surface.py` (invariante «una identità ⇒ uno
  schema») tiene ciascun envelope **byte-identico** tra l'API HTTP e il catalogo pubblicato: i modelli
  pubblicati sono gli **stessi** serviti dalle rotte (nessun modello parallelo). Import lazy del catalogo
  dalla CLI → nessun costo di avvio. `docs/contracts.md` e `ROADMAP.md` (ARCH-4) aggiornati.

### Added — BLUE-3: import diretto dei pull CTI live in un case (`--into-case`)

- I tre comandi di pull CTI live (`metis taxii poll`, `metis misp pull`, `metis opencti pull`) accettano
  ora **`--into-case <db> --case-id <id>`**: gli IOC normalizzati vengono importati **direttamente** in un
  case Metis in un solo passo, invece di scrivere un file e lanciare `case stix-import`/`misp-import`. La
  **provenienza** del pull (`taxii://…` / `misp://…` / `opencti://…`) è riportata su ogni IOC importato e
  `--confidence` ne imposta la confidenza. L'import diretto e il flusso in due passi producono lo **stesso**
  contenuto del case; un case id inesistente **fallisce chiuso** senza importare nulla. Riusa la stessa
  conversione IOC→`Indicator` degli import da file (`_indicator` + `CaseStore.add_indicators`), nessuna
  logica duplicata. Completa l'ultimo miglio operativo di BLUE-3 («CTI live **in Metis**»). Test CLI
  end-to-end offline con transport iniettato e case temporaneo (`tests/unit/test_metis_live_into_case.py`);
  CLI reference aggiornata.

### Added — TOOLS-2: CMS Scanner promosso a *present* (assessment versione→advisory)

- Nuovo modulo `olympus.artemis.cms` e opzione **`--advisories`** su `olympus artemis fingerprint`:
  dopo aver rilevato CMS + versione da un'unica risposta autorizzata (fingerprint Artemis esistente),
  confronta la versione con un **feed di advisory fornito dall'operatore** (JSON) e aggiunge finding per
  le versioni che ricadono in un intervallo affetto `[introduced, fixed)`.
- **Onesto e offline:** un match è un'**inferenza version-based** (la versione installata è in un range
  noto-affetto), **non** una conferma di sfruttabilità — i finding portano `Confidence.MEDIUM` e una
  descrizione esplicita (un fix backportato, un componente disabilitato o un controllo compensativo
  cambiano l'esposizione reale). Nessun traffico oltre il singolo GET autorizzato; nessuna enumerazione di
  plugin/temi (wpscan resta catalogato). Le vulnerabilità vengono dal feed dell'operatore, mai inventate o
  hardcoded (stesso modello di Nemesis/Metis): `load_advisories` valida severità, versioni e limiti
  (`MAX_ADVISORIES`), fail-closed sugli input malformati.
- La capability `cms-scanner` è ora derivata come **present** in `olympus.integrations.suite_catalog`
  (modulo nativo con evidenza committata `tests/unit/test_artemis_cms.py`); istogramma catalogo
  *present* 7 / *missing* 1 / *simulated* 0. `docs/professional-platform.md`, `ROADMAP.md` (TOOLS-2),
  anteprima statica e CLI reference aggiornate.

### Added — BLUE-3: CTI live via OpenCTI pull (slice; completa il trio)

- Nuovo modulo `olympus.metis.opencti` e comando **`olympus metis opencti pull`**: terzo fratello di
  `taxii poll` e `misp pull`, completa i connettori CTI live. Scarica gli indicatori via **GraphQL**
  (`POST /graphql`, paginazione Relay `hasNextPage`/`endCursor`), mappa ogni nodo nel suo `pattern` STIX
  → bundle, e normalizza a IOC riusando il parser STIX offline già testato (`bundle_to_indicators`), così
  un pull live e un `metis case stix-import` del bundle scritto danno **gli stessi IOC**. Il bundle si
  scrive owner-only (`--output`). (OpenCTI è raggiungibile anche via le sue collezioni TAXII 2.1 native
  usando `metis taxii poll`; questo client GraphQL è l'alternativa che non richiede il modulo TAXII di
  OpenCTI e aggiunge filtro `updated_at` ed esclusione dei revoked.)
- **Egress pinned e guardato** (stessa catena di TAXII/MISP/scansione), **letture bounded**
  (byte/pagine/indicatori), **caching incrementale** via filtro `updated_at` e cursore `next_since`
  (il `updated_at` più recente visto), **provenance** `opencti://host`.
- **Token fail-closed:** OpenCTI richiede sempre autenticazione, quindi `--token-env` è obbligatorio;
  nomina la variabile d'ambiente con il token, inviato come `Authorization: Bearer`, mai nel repo. Gli
  indicatori **revoked** sono esclusi dal bundle (mai importati come attivi).
- Trasporto iniettabile (`OpenCtiTransport` `Protocol`) → test interamente **offline**
  (`tests/unit/test_metis_opencti.py`: normalizzazione, esclusione dei revoked, paginazione Relay,
  cursore incrementale, limiti, filtro `updated_at`, header Bearer, errori GraphQL, rifiuti
  `401/403/5xx`/JSON invalido, solo-`https`). `docs/metis.md`, `ROADMAP.md` (BLUE-3) e CLI reference
  aggiornati. **I tre connettori CTI live sono ora completi a livello di codice.**

### Added — TOOLS-4.3: budget runtime condivisi

- Il resolver `themis.resources` applica i timeout revisionati dallo stesso punto
  di esecuzione usato da CLI, API, Web e worker. I valori espliciti restano
  invariati; quelli omessi ereditano il profilo revisionato dell'engine.
- Un minimo di memoria misurato che supera `THEMIS_SANDBOX_MEMORY_BYTES` viene
  rifiutato prima della risoluzione del target. Il manifest non alza mai il tetto
  del sandbox.
- Il manifest nuclei registra ora ambiente e metodo della misura in forma
  strutturata. `docs/engines/RESOURCES.md` distingue `RLIMIT_AS`, RSS e limite
  container/cgroup e censisce tutti i profili stimati o misurati.
- Il runner L3 non forza più un timeout unico di 300 secondi e usa il resolver
  condiviso, evitando la divergenza con i job persistenti.

### Added — BLUE-3: CTI live via MISP pull (slice)

- Nuovo modulo `olympus.metis.misp_pull` e comando **`olympus metis misp pull`**: controparte MISP di
  `taxii poll`. Scarica eventi via API REST MISP (`POST /events/restSearch`), ne **unisce gli attributi**
  in un singolo evento e li normalizza a IOC riusando il parser MISP offline già testato
  (`event_to_indicators`), così un pull live e un `metis case misp-import` dell'evento scritto danno
  **gli stessi IOC**. Il pull si scrive owner-only (`--output`) e si dà a `case misp-import`.
- **Egress pinned e guardato** (stessa catena di TAXII/scansione), **letture bounded** (byte/pagine/eventi;
  MISP non ha flag *more*, una pagina corta chiude la paginazione), **caching incrementale** via filtro
  `timestamp` e cursore `next_since`, filtri `--tag`/`--since`/published-only, **provenance** `misp://host`.
- **API key fail-closed:** MISP richiede sempre autenticazione, quindi `--token-env` è obbligatorio; nomina
  la variabile d'ambiente con la chiave, inviata nell'header `Authorization` come chiave **grezza**
  (convenzione MISP), mai nel repo, mai nei log; pull rifiutato se la variabile è assente.
- Trasporto iniettabile (`MispTransport` `Protocol`) → test interamente **offline**
  (`tests/unit/test_metis_misp_pull.py`: normalizzazione, paginazione, cursore incrementale, limiti,
  filtri nel body, header di auth con chiave grezza, rifiuti `401/403/5xx`/JSON invalido, solo-`https`).
  `docs/metis.md`, `ROADMAP.md` (BLUE-3) e CLI reference aggiornati.

### Added — BLUE-3: CTI live via TAXII 2.1 (slice)

- Nuovo modulo `olympus.metis.taxii` e comando **`olympus metis taxii poll`**: scarica oggetti STIX da
  una collection **TAXII 2.1** e li normalizza a IOC riusando il parser STIX offline già testato
  (`bundle_to_indicators`), così un poll live e un `metis case stix-import` dello stesso bundle danno
  **gli stessi IOC** (pattern a uguaglianza semplice importati, compositi riportati come *skipped*, mai
  mangiati). Il bundle raccolto può essere scritto owner-only (`--output`) e dato in pasto a
  `case stix-import` con la sua provenienza.
- **Egress pinned e guardato:** il trasporto reale riusa `core.pinning` + `global_address_policy` —
  indirizzo risolto **una sola volta** dentro la socket, destinazioni private/loopback rifiutate
  (SSRF e DNS-rebinding chiusi), nessun proxy HTTP. Un server TAXII **privato** (lab locale) è
  raggiungibile solo se la lab-policy attiva ne dichiara il range, stessa catena del gate di scansione.
- **Caching incrementale** con cursore `added_after` (dall'header `X-TAXII-Date-Added-Last`),
  **paginazione** `more`/`next` **bounded** (byte/pagine/oggetti), **provenance** `taxii://host/collection`.
  Il **token** del feed arriva da una variabile d'ambiente (`--token-env`, solo il *nome*): mai nel repo,
  mai nei log; fail-closed se dichiarato e assente.
- Trasporto iniettabile (`TaxiiTransport` `Protocol`) → test interamente **offline** contro un server
  TAXII in memoria (`tests/unit/test_metis_taxii.py`: normalizzazione, paginazione, cursore incrementale,
  limiti, header di auth, rifiuti 401/403/5xx/JSON invalido, solo-https). `docs/metis.md` e CLI reference
  aggiornate.

### Added — Runner L3 riproducibile (scansione live con evidenza firmata)

- `labs/l3/run.sh`: esegue un engine mandatory (nmap/httpx/nuclei) **live** dentro il container indurito
  (`docker/Dockerfile.scanners`) contro un bersaglio privato autorizzato, producendo **evidenza firmata**
  owner-only in `.olympus/out`. Applica esattamente i flag che `require_scanner_isolation()` verifica
  (`--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--tmpfs`, utente non-root, seccomp
  di default). Nessun segreto committato: la chiave HMAC di engagement arriva da `OLYMPUS_POLICY_LAB_KEY`,
  la chiave Ed25519 dell'evidenza è generata a run time.
- Guardia anti-regressione `tests/unit/test_l3_lab.py` (sintassi bash, presenza di ogni flag d'isolamento,
  scope/lab-policy/`--i-am-authorized`/evidenza, range privato, assenza di materiale di chiave nel file).

### Added — RED-3: Nemesis, auditor offline di credenziali deboli/default/riutilizzate

- Nuovo tool **Nemesis** (`olympus nemesis audit`), prima implementazione della capability
  `password-auditor` (prima «missing»). Audit **offline** di un insieme di credenziali che l'operatore è
  autorizzato a rivedere: policy (lunghezza, classi di caratteri, soglia di **entropia stimata** opzionale),
  confronto contro una **wordlist locale** di password note/deboli/di default (percorso iniettato, mai
  scaricata), e rilevamento del **riuso** tra account.
- **Fail-closed e difensivo:** richiede `--i-am-authorized` + approval reference; input e wordlist a
  dimensione limitata; **nessuna rete**; i segreti sono **sempre mascherati** (mai resi in output o log —
  solo un fingerprint SHA-256 per il raggruppamento del riuso). Classi epistemiche esplicite nell'output
  (policy/wordlist/riuso = deterministici; entropia = inferenza). Report JSON scritto owner-only (0600).
- Capability `password-auditor` derivata ora come **present** in `olympus.integrations.suite_catalog`
  (modulo nativo con evidenza committata `tests/unit/test_nemesis.py`); `docs/professional-platform.md`,
  anteprima statica e CLI reference aggiornate.

### Added — BLUE-1 validato su telemetria Windows reale di terzi

- Il parser `windows-json` è stato eseguito su una cattura **reale** pubblica (OTRF *Security-Datasets*,
  MIT, lab simulato `theshire.local`) in layout **NXLog/Winlogbeat** — `EventID` int o stringa, provider in
  `SourceName`, **EventData appiattita a livello superiore** (nessun oggetto `EventData` annidato). Ingeriti
  **1899 eventi reali** (Sysmon 1/3/7/10/11/13/18/22/23 + Security 4624/4688); gli EventID non mappati (es. WFP
  5156) scartati come *skip-never-guess*. Conferma end-to-end anche dei Sysmon 2/17/18 aggiunti di recente.
- Fixture di regressione: estratto verbatim di 12 record reali in
  `tests/fixtures/apollo/ingest/windows-real-otrf.jsonl` + `tests/integration/test_apollo_ingest_windows_real.py`
  (verifica layout appiattito, mapping dei campi dal record piatto, skip degli ID non mappati, gating via `SourceName`).
- **Irrobustito** `_windows_provider`: ora considera anche `SourceName` (campo provider canonico degli export
  NXLog/Winlogbeat) oltre a `Provider`/`ProviderName`/`Channel`, unendoli per il gating di famiglia; un provider
  estraneo resta comunque rifiutato. Nessuna regressione sulle fixture sintetiche.

### Added — Protected engine lab (TOOLS-4.2 L1+L2 eseguito offline)

- `scripts/lab/provision_lab.sh` + `docs/engines/LAB.md`: provisioning riproducibile di un lab engine
  **offline e autorizzato per costruzione** — compila i 3 mandatory ai pin esatti dei manifest (nmap 7.992
  da sorgente, nuclei v3.11.1, httpx v1.11.0), i `nuclei-templates` al commit pinnato, un bersaglio
  host-local in range di documentazione (`192.0.2.0/24`, TEST-NET-1, non instradabile fuori host) con scope e
  lab-policy coerenti. Drift test `tests/unit/test_lab_provision.py` aggancia i pin dello script ai manifest
  (come `test_engine_dockerfile_pins.py` per l'immagine) e verifica che il bersaglio non sia mai loopback/pubblico.
- **Risultato reale (2026-11-21):** `olympus engines doctor` → exit 0 (L1 presenza/versione/commit + L2 probe
  nel sandbox di runtime) per nmap/nuclei/httpx; `nuclei` trova esposizioni reali sul bersaglio.
- **L3 confermato gated, per design:** il pipeline live `themis run` richiede, come ultimo gate,
  `require_scanner_isolation()` (OCI marker, attestazione immagine pinnata, root read-only, capability vuote,
  no-new-privs, seccomp), soddisfatto solo dentro `docker/Dockerfile.scanners` + overlay compose. L'L3 dipende
  da un host container (`DEPLOY-2`), non dai soli engine installati; nessun bypass dell'attestazione.
- Creato l'ambiente cloud personale protetto `olympus-lab` (rete limitata a `github.com`) che esegue lo stesso
  provisioning allo startup. È infrastruttura dell'account (Settings → Environments), non un file del repo.

### Added — TOOLS-4.1: mappa `required_for_commands` comando→engine, fail-closed e cablata

- Il campo `required_for_commands` del manifest `engine.toml` (un engine richiesto solo da comandi
  specifici, non `mandatory`) era **dichiarativo e inerte**: nessun percorso lo consumava e l'id era una
  stringa libera, così un typo avrebbe lasciato l'engine «richiesto per nulla» e silenziosamente non
  controllato sul percorso che lo usa — **fail-open** su un percorso di governance. Ora:
  - **Vocabolario chiuso** dei comandi che lanciano engine in `olympus.engines.commands`
    (`COMMAND_IDS`, oggi `themis.run`), **verificato contro la CLI reale**: `tests/unit/test_engine_commands.py`
    fallisce se un id non corrisponde a un comando registrato.
  - **Validazione fail-closed al load**: un `required_for_commands` che nomina un comando sconosciuto è
    rifiutato da `parse_manifest` (prima della regola mandatory-XOR).
  - **Cablaggio nel preflight condiviso**: `required_engines(..., commands=…)`, `preflight(..., commands=…)`
    e il nuovo `preflight_for_command`; `preflight_for_scanner` passa `themis.run`, così un engine marcato
    `required_for_commands=["themis.run"]` è preteso automaticamente su tutti i percorsi di scansione
    (CLI, worker, API, Web) senza che il chiamante lo nomini.
  - **Gate operatore/CI**: `olympus engines preflight --command <id>` (id sconosciuto → exit 2 USAGE).
  - Nessun manifest popola ancora la mappa (nessuna dipendenza implicita reale oggi); il meccanismo è pronto,
    validato e sicuro. Copertura in `tests/unit/test_engine_commands.py` e `test_engine_manifests.py`.

### Fixed — Apollo Windows

- Corrette le regole per named pipe e attività pianificate sui nomi nativi Windows. Il laboratorio verifica tutti e tre gli alert di BLUE-1.

### Added — BLUE-1: parser Windows/Sysmon esteso (timestomp, named-pipe, scheduled task)

- `apollo.ingest` (`windows-json`): mappati nuovi EventID ad alto segnale mantenendo la disciplina
  *skip-never-guess* e il gating per provider — **Sysmon 2** (FileCreateTime → timestomping, con
  `target_filename`/`creation_time`/`previous_creation_time`), **Sysmon 17/18** (named pipe
  created/connected → IPC/C2, con `pipe_name`) e **Security 4698** (scheduled task created → persistenza,
  con `task_name`). Allineati alla tassonomia esistente (`windows.sysmon`/`windows.security` + `event_id`,
  `process_name` derivato dal basename dell'`Image`).
- Tre regole di detection reali in `examples/input/apollo-sysmon`: `APL-SYSMON-TIMESTOMP` (T1070.006),
  `APL-SYSMON-NAMED-PIPE-C2` (T1559) e `APL-SECURITY-SCHEDULED-TASK` (T1053.005), guidate end-to-end
  dall'ingest su fixture format-fedele (`tests/fixtures/apollo/ingest/windows.jsonl`, 15 → 19 eventi
  ingeriti, 6 → 9 regole scattate). Preview statica `public/apollo.html` rigenerata dal rule pack reale.
- Resta solo la validazione contro telemetria Windows **reale** in lab autorizzato (promozione a
  live-tested); tutto il resto di BLUE-1 è coperto offline.

### Changed — CI più veloce senza indebolire i gate (`CICD-1`)

- `ci.yml`: aggiunto un blocco **`concurrency`** che annulla i run **superati di una PR** (solo
  `pull_request`, mai i run su `main`) e la **cache dei download pip** su ogni step `setup-python`. Ogni
  check obbligatorio continua a **essere eseguito e a dover passare**: nessun job saltato, reso condizionale o
  path-filtrato (il merge-gate `scripts/audit_required_checks.py` esige che ogni required sia eseguito e verde,
  quindi saltare i job pesanti romperebbe l'audit per costruzione). Si riducono coda di esecuzione e tempi di
  installazione, non le garanzie. `--verify-workflows` verde (nomi e set dei check invariati).

### Planned — AI-native multi-agent orchestration (`AI-*`, solo pianificazione)

- Aggiunta alla ROADMAP la sezione **§21.9 «Orchestrazione AI-native multi-agente (`AI`)»**: un livello AI
  **separato, opzionale e sostituibile** che **coordina** i motori deterministici esistenti (Red: Argus/
  Artemis/Helios; Blue: Apollo/Minerva/Metis; Purple: Athena/Vulcan/correlazione) sui contratti condivisi,
  **senza** sostituirli. Epic `AI-0`..`AI-7` (ADR+gap analysis e licenze MIT↔GPL-3.0; orchestratore agganciato
  ad Athena/Themis; model router multi-provider con modelli locali ed egress gated; fact graph verificabile
  con provenienza e classe epistemica; agenti Red/Blue/Purple/Verifier/Remediation con autonomia graduata;
  self-healing; console/osservabilità via WEB-7/8; eval riproducibile) con requisiti, dipendenze e criteri di
  accettazione. Vincoli cardine: **nessun bypass di Themis/scope/autorizzazione**, AI opzionale con fallback
  deterministico, nessuna ipotesi presentata come fatto, gate di qualità intatti. Nuove decisioni rimandate
  `DEC-12`..`DEC-16`; tappe `T12`/`T13`; `FUT-1` assorbito ed esteso dalla famiglia `AI-*`. **Nessun codice:**
  riferimenti esterni (Sapper-v2 MIT, Nüwa) solo da valutare, non adottati.

### Added — VAL-1 (report comparativo Vulcan)

- `olympus vulcan report --compare-baseline BASELINE --compare-output diff.json`
  scrive un companion scan-diff che classifica le finding ranked/filtrate del
  report come **nuove / risolte / persistenti** rispetto a una run precedente,
  dallo stesso core di `vulcan diff` (`diff_findings`). I due flag vanno usati
  insieme (errore USAGE altrimenti); il path è tra gli output esclusi e ha una
  riga di conferma su stderr. Puro e offline. Avanza `VAL-1` (resta la ricorrenza
  via Execution Engine `API-3`).

### Fixed — contesa SQLite all'avvio a freddo (QA-4)

- `ThemisJobStore._connect` eseguiva `PRAGMA journal_mode = WAL` a ogni apertura; il passaggio
  a WAL richiede un breve lock esclusivo che non onora `busy_timeout` ed è impossibile mentre
  altre connessioni sono aperte, quindi all'avvio concorrente su un database vuoto un processo
  poteva ricevere `SQLITE_BUSY` e **perdere la scrittura**. Introdotto `_enter_wal_mode`: riprova
  il passaggio a WAL entro un budget limitato con backoff jitterato (il primo processo converte il
  file, poi il pragma è un no-op immediato per tutti), sollevando solo su contesa sostenuta oltre
  il budget — mai un journal mode errato. Test deterministici in `tests/unit/test_themis_concurrency.py`;
  verifica ripetibile 40/40 cold-start (4 e 8 processi) dopo il fix.
- Diagnostica del benchmark offline di concorrenza (`scripts/benchmark_themis_concurrency.py`): ogni
  invio fallito registra id richiesta, processo mittente e `sqlite_errorcode`/`sqlite_errorname`
  (conteggio aggregato per classe mantenuto per la CI); riconciliazione id inviati↔presenti con
  mancanti/duplicate/inattese; fallisce su qualsiasi discrepanza producendo comunque il report JSON.
  È la diagnostica che ha individuato il difetto sopra. Test in `tests/unit/test_benchmark_themis_concurrency.py`.

### Fixed — catalogo schemi (coerenza doc↔catalogo)

- Pubblicato nel catalogo versionato il contratto `olympus.apollo-rule` 1.0.0 (`DetectionRule`):
  `docs/contracts.md` lo dichiarava già **canonico** ma non era tra i contratti pubblicati da
  `olympus core export-schemas` — ora il catalogo (33 contratti) rispecchia la policy documentata.
  Nessun cambiamento di modello: solo pubblicazione del JSON Schema già esistente.

### Fixed — ARCH-4 (contratto UI↔API stabile e versionato)

- Nuovo gate `tests/contract/test_ui_api_contract_surface.py`: pinna l'invariante **una
  identità di contratto versionata (`schema_name`@`schema_version`) ⇒ uno schema** su tutta
  la superficie API viva e il catalogo pubblicato — nessuna identità servita con due schemi
  diversi, e ogni identità condivisa col catalogo è **byte-identica** al contratto pubblicato.
- Corretta la divergenza che il gate ha scoperto: `POST /api/v1/vulcan/explain` advertising
  `epistemic_class`/`confidence` come `str` libere mentre il catalogo pubblica
  `olympus.finding-explanation` 1.0.0 con enum vincolati (stessa identità, schema diverso tra
  superfici). L'API ritorna ora il contratto pubblicato `FindingExplanationDocument` dalla
  stessa proiezione `FindingExplanation.to_dict()` di CLI e report (**riuso**, nessun modello
  parallelo); payload sul filo invariato, schema allineato al catalogo. Rimossi i modelli
  paralleli `VulcanFindingExplanationResult`/`*View`; golden OpenAPI rigenerato.

### Added — TOOLS-4.5 / API-3 (evidenze firmate emesse dal worker)

- Il **motore** emette ora l'evidenza di run firmata (`olympus.engine-run-evidence`) anche per
  i job persistenti eseguiti dal worker, non solo da `themis run --evidence`. `ThemisWorker`
  accetta `evidence_dir` + `evidence_signer` (porte iniettabili) e passa
  `evidence_path=<evidence_dir>/<job_id>.json` + signer alla stessa
  `ThemisApplicationService.run` — **nessuna implementazione parallela** di firma.
- Nuova opzione `olympus themis workers --evidence-dir`: carica la chiave di firma da
  `OLYMPUS_EVIDENCE_SIGNING_KEY_FILE` (un percorso, mai la chiave). **Fail-closed**: senza la
  chiave il worker **si rifiuta di partire** (USAGE), così non produce mai evidenza non firmata.
  Verificato offline in `tests/unit/test_themis_jobs.py`. Restano i percorsi API/Web/Athena.

### Added — ARCH-3 / API-3 (Execution Engine esplicito e osservabile)

- Il motore di esecuzione durevole di Themis (store SQLite con coda/lease/heartbeat, worker con
  preflight fail-closed e stati canonici, recupero dei lease scaduti, retry/backoff,
  cancellazione cooperativa) è ora documentato come **servizio separabile** in
  [ADR-009](docs/architecture/adr-009-execution-engine.md).
- Reso **osservabile**: `ThemisJobStore.health()` restituisce `EngineHealth` (conteggi per
  stato canonico, job attivi, e job **orfani** con lease scaduto) e il nuovo comando
  `olympus themis jobs health` lo espone (exit `0` sano, `5`/partial se degradato, così un
  monitor può agire sull'exit code). `expired_lease_count()` è il complemento **read-only** di
  `recover_expired_leases()` e non muta mai lo stato. Verificato offline in
  `tests/unit/test_themis_jobs.py`. Resta l'emissione di evidenze firmate dal motore (`API-3`).

### Added — WEB-7 (modalità avanzata: hub degli strumenti esperti)

- Nuova pagina `/advanced` (scope `capabilities:read`): un hub denso che raccoglie gli
  strumenti per operatori esperti già presenti — analisi (correlazioni, explain, ATT&CK, scan
  diff), esecuzione (nuovo assessment, job), detection & CTI (Apollo, Metis, Minerva) —
  ciascuno un link a un endpoint **già autorizzato server-side**.
- **Nessuna logica di sicurezza nel frontend**: la pagina legge solo gli scope della sessione
  per mostrare cosa l'identità può raggiungere; un tool non accessibile è elencato ma **non
  linkato**, con lo scope che richiederebbe. Seguire comunque un link a un tool non autorizzato
  resta un 403 dall'endpoint. Verificato offline in `tests/unit/test_themis_web.py`.

### Added — WEB-6 (gestione uniforme degli errori nella web app)

- Exception handler condivisi nella web app Themis: ogni `HTTPException` e ogni eccezione non
  gestita rende ora, per un browser, una **pagina HTML coerente** (`error.html`: stato, titolo
  per categoria, messaggio, ritorno alla dashboard) invece di un corpo JSON grezzo o di un
  errore generico. Un client programmatico (`Accept: application/json`, es. l'export Navigator)
  mantiene la forma `{ "detail": ... }` (content negotiation).
- **Fail-closed e opaco** (AppSec): un errore 500 mostra un messaggio generico e **non espone
  mai** `str(exc)` né uno stack trace all'operatore. Pagina d'errore accessibile
  (`role="alert"`, badge con stato in testo). Verificato offline in
  `tests/unit/test_themis_web.py` (errore HTML per browser; JSON per client API; 500 senza leak).

### Added — WEB-5 (interpretazione guidata dell'esito dell'assessment)

- La pagina di dettaglio del job (passo finale del wizard «New Assessment») mostra ora un
  blocco **Outcome** che interpreta lo stato terminale in linguaggio guidato, dallo stesso
  vocabolario canonico di CLI/API (`JobState` / `docs/run-status.md`): un titolo e una
  spiegazione per `succeeded` / `partial` / `failed` / `timed_out` / `cancelled` /
  `policy_denied`, con i **prossimi passi** (nuovo assessment, elenco job).
- **Copertura parziale esplicita** (`TOOLS-4.4`): un run `partial` — o con zero finding — non
  si legge mai come «pulito»; il blocco avvisa che il risultato non è esaustivo e mostra il
  `partial_reason` o l'errore. Badge accessibile (colore come codifica secondaria, stato
  sempre in testo). Verificato offline in `tests/unit/test_themis_web.py`. Restano l'esecuzione
  guidata coesa, i test E2E in browser (`QA-2`) e la revisione WCAG/docs (`ROADMAP.md` `WEB-5`).

### Added — DATA-2 / TECH-3 (astrazione della persistenza, backend selezionabile da DSN)

- Nuovo modulo `olympus.themis.persistence`: una **porta** `JobStore` (Protocol
  `runtime_checkable`) che fissa il contratto dello store dei job usato da worker e
  interfacce, e una **factory** `resolve_job_store(location)` come unico punto di selezione
  del backend da una location/DSN:
  - un path o un URL `sqlite://` / `file:` → store **SQLite** locale (default);
  - un DSN `postgres(ql)://` o uno schema sconosciuto → `UnsupportedBackendError`
    (fail-closed; è un `ValueError`, quindi i comandi lo rendono come exit `USAGE` con un
    messaggio chiaro, **nessuno stub** che finge di essere Postgres).
- I servizi a lunga vita — worker (`themis workers`), API (`create_app`), Web
  (`create_web_app`) e il setup del DB (`runtime.migrate`) — risolvono ora lo store tramite
  la factory, così il backend si sceglie in un solo posto. `describe_backend` riporta solo lo
  schema, mai le credenziali del DSN.
- Verificato offline (`tests/unit/test_persistence.py`, più una regressione CLI in
  `tests/unit/test_themis_jobs.py`: il worker rifiuta un DSN Postgres con un errore USAGE
  leggibile). L'adapter PostgreSQL concreto (richiede un server) resta pianificato.

### Added — SEC-4.5 / CICD-3 (pipeline di release firmata, keyless e passiva di default)

- Nuovo workflow `.github/workflows/release.yml`: su un tag `vX.Y.Z` builda wheel+sdist
  (Hatchling) e un **SBOM CycloneDX riproducibile**, genera **provenance SLSA** e firma gli
  artefatti e l'SBOM con **Cosign keyless** (bundle Sigstore), allegando tutto alla GitHub
  Release. **Nessun segreto nel repository**: firma e pubblicazione usano OIDC (Sigstore
  keyless, PyPI Trusted Publishing).
- **Passiva di default**: la pubblicazione su PyPI avviene **solo** se il build è su tag, la
  variabile di repository `PYPI_PUBLISH` è `true` **e** l'environment protetto `release` è
  approvato dall'owner — altrimenti il workflow si ferma a build-and-sign e non pubblica nulla.
- Guida e checklist owner (nessun segreto condiviso) in `docs/release.md`; proprietà di
  sicurezza verificate offline in `tests/unit/test_release_workflow.py` (trigger solo su tag e
  mai su PR, permessi minimi `contents: read`, publish gated tre volte, assenza di `secrets.`).
  Resta la verifica end-to-end su un tag reale dopo l'attivazione owner.

### Added — TOOLS-4.1 (prontezza engine nella Web, pagina di preview del lancio)

- La pagina di preview del lancio guidato (`/assessments/preview`, «Olympus is about to run»)
  mostra ora un blocco **Engine readiness** derivato dallo stesso preflight **governato**
  condiviso (`preflight_for_scanner`) per lo scanner risolto. È distinto dalla prontezza
  *adapter* del catalogo capability: qui un **binario** di engine assente o al pin sbagliato
  viene segnalato — con il comando di installazione **pinnato** — **prima** di accodare il job,
  invece di scoprirlo solo quando il worker lo fa fallire.
- È **advisory** e read-only (nessuna scansione, nessun I/O sul target): il worker resta
  l'autorità fail-closed e rifiuta il job se un engine richiesto manca. Badge accessibile
  (colore come codifica **secondaria**, lo stato è sempre scritto in testo — WCAG 1.4.1).
  Verificato offline in `tests/unit/test_themis_web.py` (engine mancante → avviso con install
  pinnato; preflight ok → «All required engines are installed and pinned»).

### Added — TOOLS-4.1 (endpoint API di prontezza engine)

- Nuovo endpoint read-only `GET /api/v1/engines/preflight` (scope `capabilities:read`), con il
  parametro opzionale `?scanner=<nome>`: espone il contratto versionato
  **`olympus.engine-preflight` 1.0.0** (`required`, `blocking`, `ready`, `exit_code`) tramite
  lo stesso core condiviso del preflight. Un client può così controllare la prontezza degli
  engine (i `mandatory` più lo scanner governato nominato) **prima** di accodare un job,
  invece di scoprire la mancanza solo quando il worker fa fallire il job. L'endpoint **non
  esegue alcuna scansione** e non fa I/O sul target; un nome scanner malformato → `422`.
- Decisione architetturale (Tech Lead/AppSec): l'API **accoda** e il worker **esegue**, quindi
  il preflight *bloccante* vive nel worker (già fatto), non al submit sul nodo API — che in un
  deployment split potrebbe non avere gli engine installati. L'endpoint read-only riflette il
  nodo che risponde ed è il modo corretto di esporre `ENGINE_MISSING` via HTTP senza
  falso-blocco del submit. Golden OpenAPI, manifesto di parità e `api-reference.md` aggiornati;
  test di contratto/scope offline. Resta la superficie Web equivalente (`ROADMAP.md` `TOOLS-4.1`).

### Added — TOOLS-4.1 (preflight fail-closed automatico nel worker dei job persistenti)

- Il **worker** Themis (`ThemisWorker.run_next`) invoca ora **automaticamente** il preflight
  condiviso degli engine sul ramo di esecuzione live, **dopo** la ri-autorizzazione del
  manifest firmato bound al job e **prima di qualsiasi risoluzione o attività di rete sul
  target**:
  - controlla i `mandatory` (`nmap`/`nuclei`/`httpx`) più lo scanner nominato quando governato;
  - un engine mancante/inutilizzabile → audit record redatto (`themis.engine-preflight`,
    `outcome=refused`) e job in stato **`failed`** (fail-closed, mai `succeeded`/`partial`),
    con il service di scansione **mai raggiunto** (zero I/O sul target).
- Il preflight è una **porta iniettabile** (`ThemisWorker.engine_preflight`, come `clock` e
  `manifest_authorizer`): default = host reale, i test iniettano un verdetto deterministico.
  Verificato offline con un service doppio che fallisce-se-invocato e un verdetto bloccante
  iniettato. Restano il cablaggio in API/Web e la parità cross-interfaccia (`ROADMAP.md`
  `TOOLS-4.1`).

### Added — TOOLS-4.1 (preflight fail-closed automatico in `themis run`)

- Il percorso di **esecuzione diretta live** di `olympus themis run` (`THEMIS_ENABLE_LIVE_SCANS`
  attivo e senza `--simulate`) invoca ora **automaticamente** il preflight condiviso degli
  engine (`olympus.engines.preflight.preflight_for_scanner`), subito **dopo** l'autorizzazione
  (manifest firmato o lab-policy) e **prima di qualsiasi risoluzione DNS o attività di rete sul
  target**:
  - controlla gli engine `mandatory` (`nmap`, `nuclei`, `httpx`) più lo scanner nominato quando
    Olympus lo governa con un manifest;
  - un engine mancante, l'engine sbagliato, una versione/commit diversa dal pin o un dato pin
    rotto → **exit 8 `ENGINE_MISSING`** con messaggio che riporta l'engine non pronto e il
    comando di installazione **pinnato** (mai `@latest`/apt), e un record di audit redatto
    (`themis.engine-preflight`, `outcome=refused`, nessun segreto né dato del target);
  - **il service di scansione non viene mai raggiunto** quando il preflight fallisce (zero
    I/O sul target), e `--simulate` non avvia engine quindi non attiva il preflight.
- Decisione di sicurezza (AppSec): il preflight gira **dopo** i gate di autorizzazione, così un
  chiamante non autorizzato non apprende nulla sugli engine. Offline, deterministico, verificato
  con una lab-policy sintetica e un service doppio che fallisce-se-invocato. Restano il
  cablaggio automatico in API/Web/worker e la parità cross-interfaccia (`ROADMAP.md` `TOOLS-4.1`).

### Added — BLUE-1 (ingest Apollo Windows/Sysmon: più event ID ad alto valore di detection)

- Il parser `windows-json` di Apollo copre ora sette nuovi `EventID` Windows, con
  campi documentati e stabili, mantenendo il contratto *skip-never-guess* e il
  gating per provider/famiglia (`windows.sysmon`/`windows.security`):
  - **Sysmon 7** (image/DLL load → DLL sideloading), **8** (CreateRemoteThread →
    process injection), **10** (ProcessAccess → credential dumping/LSASS), **23**
    (FileDelete → indicator removal).
  - **Security 4688** (process creation nativa, equivalente di Sysmon 1), **4697**
    (servizio installato → persistenza/privesc), **4720** (account utente creato).
- Per rendere robuste le regole (match per **uguaglianza esatta**), oltre a
  `process_name` il parser deriva ora `target_process_name` dal target degli
  eventi cross-process (Sysmon 8/10) e `loaded_module_name` dal modulo caricato
  (Sysmon 7): una regola può così matchare `lsass.exe` o il nome di una DLL senza
  dipendere da un path completo fragile.
- Tre nuove regole di detection d'esempio in `examples/input/apollo-sysmon`,
  guidate end-to-end dall'ingest: accesso a LSASS (`APL-SYSMON-LSASS-ACCESS`,
  T1003.001), remote-thread injection (`APL-SYSMON-REMOTE-THREAD-INJECTION`,
  T1055), installazione di servizio (`APL-SECURITY-SERVICE-INSTALL`, T1543.003).
- Fixture format-fedele (`tests/fixtures/apollo/ingest/windows.jsonl`) ampliata ai
  nuovi eventi (dati sintetici, IP riservati/documentazione) con un id non mappato
  (4634) a presidio del ramo *skip*; test d'integrazione aggiornati (15 eventi
  ingeriti, sei regole scatenate) e anteprima statica `public/apollo.html`
  rigenerata (nuovo rule pack). **Offline, deterministico, nessuna rete.** Resta la
  validazione contro telemetria Windows reale in lab autorizzato (`ROADMAP.md`
  `BLUE-1`).

### Added — WEB-8 (viste Web di correlazioni e spiegabilità) — chiude il "resta Web" di CORR-2/EXPL-2

- Due nuove pagine Web espongono i contratti di conoscenza nel browser, ciascuna
  sullo **stesso core offline** del comando CLI e dell'endpoint API (nessuna
  scansione, nessuna rete):
  - **`/correlations`** (`GET` form + `POST`, scope `findings:read`, CSRF): correla
    un array JSON di `olympus.finding` incollato con
    `vulcan.correlate.correlations_document` — lo stesso documento
    `olympus.correlations` di `olympus vulcan correlate` e di
    `POST /api/v1/vulcan/correlate`. Ogni correlazione è mostrata **con la sua
    classe epistemica** (`deterministic_result`/`suggested_correlation`/
    `unverified_hypothesis`) e un banner chiarisce che una correlazione è una
    relazione, non una prova di compromissione — **invariante `WEB-8`: nessuna vista
    presenta un'ipotesi come fatto dimostrato**. Input malformato/oltre-limite → 422.
  - **`/explain`** (`GET` form + `POST`, scope `findings:read`, CSRF): rende la
    spiegazione `EXPL-1` di un `olympus.finding` incollato con
    `vulcan.explain.explain_finding` — fattori di rischio, ogni claim con la sua
    classe epistemica (un'inferenza non è mai mostrata come osservazione) e i limiti;
    derivata solo dai campi del finding, nulla di recuperato o inventato.
- Nuovi template `correlations.html`/`explain.html`, link in `base.html`, bound sugli
  input (`MAX_KNOWLEDGE_INPUT_BYTES`, `MAX_CORRELATION_FINDINGS`), parser JSON
  fail-closed. Manifesto di parità delle route aggiornato (4 route Web), `docs/web.md`
  aggiornato. Test Web in `tests/unit/test_themis_web.py` (classe epistemica mostrata,
  `shared-weakness`/`unverified_hypothesis` visibili, scope-denied 403, CSRF forgiato,
  input malformato). Avanza `WEB-8` e chiude la vista Web residua di `CORR-2` ed
  `EXPL-2` (resta la UX trasversale più ampia di `WEB-8`).

### Added — CORR-1 (correlazione `shared-weakness`, classe `unverified_hypothesis`)

- Nuovo kind di correlazione **`shared-weakness`** in `vulcan.correlate.correlate_findings`:
  uno stesso **CWE** (classe di debolezza, non una vulnerabilità concreta) presente su
  **≥2 asset distinti** diventa una correlazione graduata `unverified_hypothesis` /
  confidence `low` — un *lead* che la debolezza possa essere **sistemica**, da rivedere,
  **mai** prova che gli asset condividano la stessa vulnerabilità né affermazione di
  compromissione. È la relazione più debole e la prima a usare `unverified_hypothesis`,
  completando la scala epistemica `deterministic_result` → `suggested_correlation` →
  `unverified_hypothesis`. Lo `shared-cve` deterministico resta il compagno forte, emesso
  in parallelo quando c'è un CVE concreto condiviso.
- Contratto versionato `olympus.correlation` / `olympus.correlations` 1.0.0: l'enum `kind`
  guadagna `shared-weakness` (cambiamento **additivo**, come fu per `ioc-event`); golden,
  catalogo JSON Schema e golden OpenAPI (`/api/v1/vulcan/correlate`) rigenerati. Puro,
  offline, deterministico (ordinamento `(kind, key)`).
- Test unit in `tests/unit/test_vulcan_correlate.py` (soglia ≥2 asset distinti, nessuna
  correlazione su singolo asset, non-promozione a classe più forte, coesistenza con
  `shared-cve`, round-trip del documento versionato con il nuovo kind) e **mutation gate**
  esteso in `tests/mutation/test_guardrails.py` (`correlate_findings`, 84% di mutanti
  uccisi). `docs/correlation.md` aggiornato. Chiude il pezzo `unverified_hypothesis` di
  `CORR-1` (restano le superfici profonde Web/report in `CORR-2`).

### Added — INT-2 (SDK plugin documentato + template per adapter esterni)

- Nuova guida `docs/plugins.md`: l'SDK stabile per scrivere un adapter scanner
  di terze parti come pacchetto separato — il contratto dell'adapter (subclass
  concreta di `ScannerAdapter`, `name`/`binary`, `build_argv` a vettore fisso,
  `parse` fail-closed, nessun override del confine scope-safe `run`/`resolve`), il
  modello di sicurezza **default-deny** (discovery via entry-point
  `olympus.scanner_adapters`, caricato solo se sul'allowlist
  `OLYMPUS_SCANNER_PLUGIN_ALLOWLIST`, altrimenti *skipped*/*rejected* con motivo), e
  il packaging via `pyproject.toml`.
- Nuovo template copy-me `examples/plugins/example_scanner_adapter.py`: un adapter
  concreto e commentato (argv fisso, parsing JSONL con de-dup, `ParseError`
  fail-closed su riga di risultato corrotta, empty onesto) più
  `examples/plugins/README.md`.
- Verifica offline end-to-end in `tests/unit/test_example_plugin_template.py`: il
  template viene fatto passare nel **motore di discovery reale**
  (`olympus.themis.plugins.discover_adapters`) — approvato con allowlist, *skipped*
  senza, non sovrascrive `run`/`resolve`, parsa e de-duplica, fallisce chiuso su
  output corrotto. Il motore di discovery era già presente (`DEV-B`); questa
  change ne consegna l'SDK documentato e il template verificato, chiudendo
  `INT-2` (la firma crittografica dei plugin resta separata, `SEC-4.5`).

### Added — DEMO-2 (grafici SVG deterministici nella dashboard demo)

- La dashboard demo statica (`public/dashboard.html`, generata da
  `scripts/build_preview.py`) ora mostra i **conteggi per severità** e la
  **copertura ATT&CK per tattica** come **grafici a barre SVG inline**, accanto
  alle tabelle dati che restano la table-view accessibile. I grafici sono
  deterministici (geometria intera), senza script e renderizzati sotto la CSP
  statica stretta della preview.
- Accessibilità e onestà: il colore è una codifica **secondaria** — ogni barra
  porta etichetta e valore come testo e ha un `aria-label` riepilogativo sul
  grafico; la severità usa la palette **status riservata** (critical→info, con
  override per il tema scuro), un conteggio **0 non disegna barra** (empty onesto),
  e la tattica usa un'unica tinta di magnitudine. Nessun dato reale: i conteggi
  restano sintetici ed etichettati come demo.
- Nuovo helper puro `_bar_chart` nel generatore; `_STYLE` esteso con le classi dei
  grafici e gli override dark-mode. Test in `tests/unit/test_build_preview.py`
  (presenza dei due grafici, classi status, barra assente per valore 0, table-view
  conservata, determinismo del generatore); il gate anti-drift
  `test_committed_preview_is_current` resta verde. Avanza `DEMO-2` (restano:
  identità visiva completa e flussi rappresentativi aggiuntivi).

### Added — DOCS-2 (riferimento API generato dallo schema OpenAPI, anti-drift)

- Nuovo `docs/api-reference.md` **generato dallo schema OpenAPI live** dell'app Themis
  (`olympus.api_reference.render_document`), unica fonte di verità, con
  `scripts/generate_api_reference.py` (`--check` come gate anti-drift). Ogni operazione
  HTTP elenca metodo+path, lo scopo (dalla docstring dell'endpoint) e il **contratto
  versionato** di request e response, risolto dai costanti `schema_name`/`schema_version`
  del modello (es. `olympus.hermes-secret-scan` `1.0.0`). Puro, offline, deterministico
  (operazioni ordinate per path poi metodo); l'autenticazione e lo scope per-endpoint
  restano documentati in `docs/web.md`.
- Gate anti-drift con lo stesso meccanismo del CLI reference: il test
  `tests/unit/test_api_reference.py::test_committed_reference_is_current` fallisce se la
  pagina committata non combacia con lo schema generato, così la documentazione non può
  divergere dall'API reale (più test di determinismo, blocco delimitato e presenza degli
  endpoint/contratti reali). Avanza `DOCS-2` (restano: guide Web UI per tool e guida deploy
  split).
### Added — WEB-3 (workbench Web per Helios, Hermes e Proteus)

- Gli ultimi tre moduli senza pagina Web dedicata ne hanno ora una, che guida dal
  browser lo stesso core offline della slice API (`API-2`), scope-gated e
  CSRF-protetta — nessuna rete/scan/invio dal server:
  - **Helios** `/helios` (+ `POST /helios/identify`, scope `helios:read`):
    identificazione **passiva** del servizio da un banner acquisito e/o una porta
    (`sanitize_banner`/`identify_banner`/`service_for`/`is_risky`); il banner è
    l'unica evidenza, la porta è solo fallback dichiarato (`identified_from`), un
    banner sconosciuto è riportato onestamente, mai promosso a claim. Richiesta
    vuota (né banner né porta) → 422.
  - **Hermes** `/hermes` (+ `POST /hermes/scan`, scope `hermes:read`): scansione
    offline del testo incollato con lo stesso core `scan_text` della CLI; i valori
    dei finding sono **mascherati** — il server non rende mai il segreto grezzo
    come finding (solo l'eco dell'input dell'operatore nella textarea, come fa già
    `/argus`). Testo vuoto → 422.
  - **Proteus** `/proteus` (+ `POST /proteus/validate`, scope `proteus:read`):
    validazione/normalizzazione offline dei metadati non-target della campagna con
    lo stesso core del campaign builder, **prima** di autorizzazione/scope; nessuna
    email inviata, metadati malformati → 422.
- Nuovi template `helios.html`/`hermes.html`/`proteus.html`, link in `base.html`,
  manifesto di parità delle route aggiornato (`docs/parity/themis-vap-runtime.json`,
  6 route Web), `docs/web.md` aggiornato. Test Web in `tests/unit/test_themis_web.py`
  (GET, POST felice, **scope-denied 403**, CSRF forgiato, Hermes non rende il segreto
  grezzo come finding). **Ogni tool dell'ecosistema ha ora sia una slice API sia una
  pagina Web** — avanza `WEB-3`.

### Added — API-2 (slice API passive e offline per Helios, Hermes e Proteus)

- Gli ultimi tre moduli dell'ecosistema senza slice API dedicata ne hanno ora una,
  tipizzata, versionata, **passiva e offline** (nessuna rete/scan/invio dal server):
  - **Helios** — `POST /api/v1/helios/identify-service` (scope `helios:read`, contratto
    `olympus.helios-service-identification` 1.0.0): identifica un servizio da un banner
    acquisito e/o una porta, con lo stesso core `olympus.helios.scanner` (banner sanificato
    e matchato; la porta è solo fallback, `identified_from` dichiara la fonte; banner
    sconosciuto riportato onestamente, mai promosso a claim).
  - **Hermes** — `POST /api/v1/hermes/scan-text` (scope `hermes:read`, contratto
    `olympus.hermes-secret-scan` 1.0.0): scansione offline di testo fornito con lo stesso
    core `scan_text` della CLI; i valori dei finding sono **mascherati** prima di lasciare
    il server (nessun segreto grezzo restituito), con fingerprint per de-dup.
  - **Proteus** — `POST /api/v1/proteus/validate-campaign` (scope `proteus:read`, contratto
    `olympus.proteus-campaign-validation` 1.0.0): valida e normalizza i metadati non-target
    della campagna (igiene header, email mittente normalizzata, landing URL bounded) con lo
    stesso core del campaign builder, **prima** di autorizzazione/scope; nessuna email
    inviata, input invalido → 422.
- Nuovi scope `helios:read`/`hermes:read`/`proteus:read` in `themis.identity.SCOPES`.
  Golden OpenAPI (`tests/fixtures/contracts/openapi.json`) e manifesto di parità delle route
  (`docs/parity/themis-vap-runtime.json`) rigenerati/aggiornati; `docs/web.md` documenta le
  tre slice. Test di contratto e **scope-denied (403)** per ciascuna in
  `tests/unit/test_themis_api.py` (incluso: Hermes non restituisce mai il segreto grezzo;
  Helios non promuove un banner sconosciuto; Proteus rifiuta i metadati malformati). **Ogni
  tool dell'ecosistema espone ora una slice API** — avanza `API-2` (resta: parità Web in
  `WEB-3` e multiutente avanzato in `API-4`).

### Added — PURPLE-1 (esercizio purple: replay di detection, offline e scope-safe)

- Nuovo core puro `athena.purple.evaluate_detection_exercise` → `PurpleExerciseReport`
  e CLI `olympus athena purple`: rigioca una traccia di telemetria d'attacco attraverso
  il rule set **tramite la valutazione Apollo** (`ApolloApplicationService.run`, lo
  **stesso** motore di `apollo run`, nessun motore parallelo) e assegna a ogni tecnica
  ATT&CK del piano l'esito **detected** (una regola è scattata portando quella tecnica)
  o **missed** (gap di detection). È il quarto anello che mancava a `VAL-3`
  (ATT&CK↔regola↔telemetria↔**esito**).
- Onesto e fail-closed: un gap non è mai contato come detection perché una regola esiste
  «sulla carta»; le tecniche rilevate **fuori dal piano** sono riportate a parte
  (`unexpected_detections`), non nel punteggio; piano vuoto o id ATT&CK malformato →
  `ValueError` (nessun punteggio su input non valido). Deterministico, offline: nessuna
  rete, nulla viene attaccato — è un **replay**, non exploitation. Il documento JSON porta
  un `limit` esplicito (dimostrare la detection contro un attacco live autorizzato richiede
  il lab `PURPLE-2`).
- CLI `olympus athena purple --rules DIR --events ATTACK.ndjson --technique T#### ...`
  (tabella/json, `--strict` → exit 1 su gap). `docs/apollo.md`, `labs/mars/README.md` (passo
  5b) e `docs/cli-reference.md` aggiornati.
- Dimostrato **end-to-end sul lab riproducibile `PURPLE-2`**: test d'integrazione in
  `tests/integration/test_mars_purple_scenario.py` (7/7 tecniche rilevate sul trace mars,
  e una tecnica non coperta segnalata come gap). Unit+CLI in `tests/unit/test_athena_purple.py`;
  copertura branch 100% del nuovo modulo. Avanza `PURPLE-1` (resta: la generazione di un
  attacco simulato live e l'evidenza firmata del retest per `VAL-2`, in lab autorizzato).

### Added — VAL-3 (serie temporale della copertura difensiva, offline)

- Nuovo motore `apollo.coverage_trend.build_coverage_trend` → `CoverageTrend` che
  **riusa** la matrice di copertura ATT&CK (`apollo.coverage.assess_coverage`) su una
  serie ordinata di snapshot di telemetria (rule set tenuto fisso, oldest-first) e
  riporta l'evoluzione della copertura: per ogni snapshot le metriche strutturali, le
  tecniche **newly_covered**/**newly_blind** rispetto al precedente e il delta di
  copertura. Nessun motore parallelo (estende la linea `PURPLE-1`). Puro, offline,
  deterministico.
- Metriche **auto-descrittive**: il documento JSON porta `metric_definitions`
  (`structural_detection_coverage = covered/total`, `partial_ratio`, `blind_spot_ratio`)
  e un `limit` esplicito — sono misure di copertura **strutturale** (una regola esiste e
  la sua telemetria è presente), **non** detection provata: dimostrare che una regola
  scatti su un attacco reale richiede una simulazione autorizzata (`PURPLE-1`).
- **Onestà sui gap:** una tecnica che torna cieca (log source perso tra due snapshot) è
  segnalata come `newly_blind` e il trend riporta una regressione **anche quando primo e
  ultimo snapshot mostrano la stessa copertura** — un gap non è mai mediato via.
- CLI `olympus apollo coverage-trend --rules DIR --snapshot FILE ...` (tabella/json,
  `--strict` → exit 1 su regressione; `--snapshot` NDJSON di telemetria, oldest-first,
  min 2). `docs/apollo.md` e `docs/cli-reference.md` aggiornati.
- Test `tests/unit/test_apollo_coverage_trend.py` (engine + CLI): regressione intermedia
  non nascosta, metriche con definizioni e limite, formule documentate, determinismo,
  rule set vuoto senza divisione per zero, exit code canonici; copertura branch 100% del
  nuovo modulo. Corretto anche `test_cli_reference.py` (ordinamento robusto per nomi di
  comando con prefisso condiviso, es. `coverage`/`coverage-trend`). Avanza `VAL-3`
  (resta: l'anello dell'esito della simulazione e la validazione in lab, `PURPLE-1/2`).

### Changed — VAL-2 (chiusura di un finding solo con evidenza di retest, fail-closed)

- Un finding non può più essere marcato `closed` sulla parola di chi lo muove: il
  percorso generico del lifecycle (`transition`/`record_transition`) ora **rifiuta**
  ogni transizione `→ closed` e rimanda al nuovo
  `core.finding_lifecycle.close_after_retest(finding, *, actor, retest_evidence,
  reason="")`. Questa è l'**unica** via per chiudere, e accetta soltanto un
  **riferimento reale** all'evidenza del retest — un custody id `olympus.evidence`
  (`EVD-YYYY-NNNNN`) o un digest SHA-256 — mai testo libero: un riferimento assente
  o non valido è rifiutato (`FindingTransitionError`) e non cambia nulla
  (fail-closed). Un retest **fallito** non è una chiusura (il finding resta aperto o
  torna a `confirmed`, senza gate).
- `can_transition`/`FINDING_TRANSITIONS` restano invariati (il gate vive nelle
  funzioni applicative, non nella mappa strutturale), così la semantica di
  riapertura su recidiva e «closed è raggiungibile» restano oneste.
- Contratto `olympus.finding-transition`: nuovo campo **additivo** `retest_evidence`
  (opzionale, default `null`), validato a livello di modello (accetta solo un
  riferimento reale, normalizza il digest in minuscolo) — defense in depth — così il
  ledger di audit immutabile non può registrare una chiusura «provata» da prosa.
  Golden e catalogo schemi rigenerati (32 contratti); backward-compatible (i record
  esistenti senza il campo restano validi).
- Nuovo helper canonico condiviso `core.references.evidence_reference` /
  `is_evidence_reference`: l'unico posto che riconosce un riferimento di evidenza
  reale (custody id o SHA-256), riusato dal modello e dal lifecycle.
- **Parità di superfici:** CLI `olympus vulcan transition --to-status closed`
  richiede `--retest-evidence`; la pagina di dettaglio Web (`/findings/{id}`) chiede
  l'evidenza del retest prima di registrare una chiusura e la mostra in una colonna
  dedicata della cronologia. `docs/cli-reference.md` rigenerato;
  `docs/findings.md` aggiornato.
- Test: `tests/unit/test_core_references.py` (nuovo), `test_finding_lifecycle.py`,
  `test_finding_transitions.py`, `test_vulcan.py` (CLI) e `test_themis_web.py` (Web)
  — rifiuto senza evidenza e da testo libero, custody id e SHA-256 normalizzato,
  stato sorgente illegale, parità CLI/Web, validazione di contratto; copertura branch
  100% dei moduli core toccati. Avanza `VAL-2` (resta: evidenza firmata da simulazione
  autorizzata `PURPLE-1`/`TOOLS-4.5` e lab riproducibile `PURPLE-2`).

### Added — VAL-1 (report comparativo Vulcan)

- Nuovo motore `vulcan.comparative.build_comparative_report` → `ComparativeReport`
  che, su una storia ordinata di assessment, assembla in **un unico documento
  leggibile** il lifecycle dei finding sull'intera storia (nuovi/persistenti/
  ricomparsi/risolti) e, opzionalmente, l'asset-diff della superficie d'attacco
  (baseline→current). **Riusa** i due motori esistenti
  (`vulcan.lifecycle.classify_lifecycle` e `vulcan.compare.diff_assets`) verbatim
  invece di derivarne uno parallelo: è una proiezione come `trend`/`lifecycle`,
  non un nuovo contratto condiviso. Puro, offline, deterministico.
- CLI `olympus vulcan comparative-report --snapshot … [--asset-baseline …
  --asset-current …]`: Markdown di default (un report è fatto per essere letto),
  `--format json` per il documento versionato `olympus.comparative-report` 1.0.0
  che incorpora le proiezioni `lifecycle`/`asset-diff` **campo per campo**,
  `--output` con scrittura atomica. L'asset-diff è incluso solo se si passano
  **sia** baseline **sia** current (altrimenti errore d'uso). Exit code `1`
  quando lo stato peggiora — un finding **nuovo** o **ricomparso**, o la
  superficie d'attacco **cresciuta** — `0` altrimenti.
- Il testo controllato dal bersaglio (titoli, hostname) è neutralizzato dallo
  stesso escaper Markdown testato del report a run singolo
  (`vulcan.report.markdown_text`, promosso da privato ad alias pubblico per
  single-source): un titolo di finding non può forgiare la struttura del report
  né un link cliccabile. Regressioni in `tests/unit/test_vulcan_comparative.py`
  (storia a tre assessment, regressione da sola espansione di superficie, parità
  con le proiezioni condivise, sicurezza dell'escaping, exit code canonici) e
  `docs/cli-reference.md` rigenerato. Avanza `VAL-1` (resta: la sola ricorrenza
  via Execution Engine, `API-3`).

### Changed — QA (il motore di correlazione entra nel mutation gate)

- `olympus.vulcan.correlate.correlate_findings` — il confine di correttezza di
  sicurezza che deriva le correlazioni deterministiche (asset-overlap, shared-cve,
  shared-evidence) — è ora protetto dal **mutation gate** (prima non lo era, a
  differenza degli altri confini). Aggiunto il file a `only_mutate`, il selettore
  al target `test-mutation` e la voce in `check_mutation_gate.py`; un test nella
  suite di mutazione fissa le soglie di join (≥2 sorgenti/asset distinti), i tipi
  di relazione, `confidence=high`/`deterministic_result`, e — blindando il fix
  CORR-1 — la regola che shared-evidence correla solo su riferimenti reali
  (custody id / digest), mai sul testo libero. Score misurato: **80%** (105/132),
  ben sopra il floor del 35%. Nessun cambiamento al codice di produzione.

### Fixed — CORR-1 (shared-evidence: niente false correlazioni da evidenze testuali)

- `olympus.vulcan.correlate.correlate_findings` produceva una correlazione
  **shared-evidence** (`deterministic_result`, confidenza `high`) per qualsiasi
  stringa condivisa in `Finding.evidence`. Ma `Finding.evidence` è quasi sempre
  testo libero diagnostico degli scanner (`tool=sqlmap`, `service=http`,
  `parameter=q`), non un riferimento a un artefatto di custody. Due finding non
  correlati (asset e sorgenti diversi, nessun CVE comune) che condividevano
  incidentalmente una di quelle stringhe venivano quindi presentati come
  «corroborati da un artefatto comune» — un falso positivo che spaccia testo
  incidentale per corroborazione provata, in contrasto col principio del progetto
  (una correlazione non deve mai presentare un'ipotesi come fatto dimostrato) e
  con la docstring stessa (che parla di «custody id o digest»). Ora la
  correlazione shared-evidence usa **solo** le voci di `Finding.evidence` che sono
  riferimenti reali — un id di custody `EVD-YYYY-NNNNN` o un digest SHA-256
  (confrontato case-insensitive) — e ignora il testo libero. Regressione in
  `tests/unit/test_vulcan_correlate.py`.

### Added — SEC-4.3 (verifica post-merge e rollback)

- Il workflow in sola lettura `post-merge-verification` verifica dopo ogni merge
  tutti i 16 check obbligatori sullo stesso SHA e conserva report, ruleset e
  check-run per 90 giorni. Il registro versionato degli SHA noti-buoni contiene
  ora `0aef49b4a3c1fd262352cede3b15a1f708d0645c`, certificato dal run post-merge
  `43226142363`; il runbook bilingue include la prova riproducibile di revert con
  tree iniziale e finale identici.

### Added — VAL-1 (diff della superficie d'attacco sugli asset)

- Nuovo motore `vulcan.compare.diff_assets` → `AssetSurfaceDiff`, controparte del
  diff dei finding: classifica ogni `olympus.asset` tra due snapshot in **nuovi**
  (la superficie è cresciuta), **rimossi** e **persistenti**, per identità logica
  (`asset_id`, folding con `dedupe_assets`). Gli asset persistenti portano entrambi
  i rappresentanti ed espongono `criticality_changed` e `attack_surface_changed`
  (type/hostname/IP ordinati differenti). Puro, offline, deterministico
  (ordinamento per `asset_id`). CLI `olympus vulcan asset-diff --baseline … --current …`
  (tabella/`--format json`), exit code `1` quando la superficie si espande (nuovi
  asset), `0` altrimenti. Avanza `VAL-1` (resta: report comparativi e ricorrenza
  via Execution Engine).

### Added — CORR-2 (companion delle correlazioni nel report)

- `olympus vulcan report --correlations PATH` scrive un documento companion
  versionato `olympus.correlations` sulle stesse finding ranked/filtrate del
  report, dall'unico core offline `vulcan.correlate.correlations_document` (stessa
  logica di `--explanations` per `EXPL-2`): il report porta con sé le relazioni
  tra finding senza una chiamata separata, byte-identico a CLI e API. Resta per
  `CORR-2` solo la vista Web (via `WEB-8`).

### Added — CORR-2 (superficie API per le correlazioni)

- Nuovo endpoint `POST /api/v1/vulcan/correlate` (scope `findings:read`) che
  proietta lo **stesso** documento versionato `olympus.correlations` reso dalla
  CLI, dall'unico core offline `vulcan.correlate.correlations_document`: body
  `{findings, indicators, events}` (liste con tetti; serve almeno `findings`,
  oppure `indicators` ed `events` insieme — stessa regola della CLI), risposta
  `CorrelationsDocument`. Puro e offline: il server non esegue scansioni né
  richieste di rete. Nuovo modello `VulcanCorrelateRequest` (`extra="forbid"`,
  validazione cross-campo), manifesto di parità e golden OpenAPI aggiornati. Resta
  per `CORR-2`: la vista Web e l'integrazione nel report.

### Added — CORR-1 (relazione cross-modulo: IOC Metis ↔ evento Apollo)

- Quarta relazione in `vulcan.correlate`: **ioc-event** — un valore di indicatore
  Metis (`olympus.metis-case`) **osservato** in un evento Apollo (`olympus.event`,
  in un qualunque valore di attributo o nell'`asset_id`) collega la threat intel
  alla telemetria. Nuova `correlate_indicators_with_events` + estensione di
  `correlations_document(findings, *, indicators, events)`. **Prima relazione non
  deterministica:** il match è esatto su valore normalizzato (strip + lower, quindi
  case-insensitive per domini, URL, email, hash e CVE; letterali IP invariati), ma
  un hit IOC è un **lead** da verificare, non la prova che l'evento sia l'entità a
  cui l'intel si riferiva (indirizzi e domini sono riusati/condivisi) → classe
  **`suggested_correlation`**, confidence `medium`, e la `reason` lo dichiara: una
  correlazione ipotetica non è mai presentata come fatto né come compromissione.
  CLI: `olympus vulcan correlate --case case.json --events events.json` (più nuovo
  `vulcan.aggregate.load_events`). Contratto `olympus.correlation` 1.0.0 esteso in
  posa (enum `kind` +`ioc-event`), golden JSON Schema rigenerati (32 contratti).
  **Completa il corpus dei kind di `CORR-1`;** restano le superfici profonde API/Web
  e il report in `CORR-2`.

### Added — CORR-1 (relazione cross-modulo: evidenza Minerva ↔ finding)

- Terza relazione deterministica in `vulcan.correlate.correlate_findings`:
  **shared-evidence** — un artefatto di evidenza Minerva (il riferimento in
  `Finding.evidence`, che punta a un id/digest `olympus.evidence`) citato da **≥2
  finding distinti**: i finding sono corroborati da un artefatto comune. Il join è
  sulla citazione stessa (fatto deterministico sui finding), i riferimenti vuoti
  non collegano nulla, e **non** è un'affermazione che l'artefatto dimostri una
  compromissione → `deterministic_result`, come gli altri due casi. Nessun nuovo
  input o superficie CLI: la chiave di join vive già sul finding. Contratto
  `olympus.correlation` 1.0.0 esteso in posa (l'enum `kind` guadagna
  `shared-evidence`; contratto non ancora rilasciato, golden JSON Schema
  rigenerati). Completa il **corpus dei tre casi tipo** di `CORR-1`; resta il kind
  IOC (Metis) ↔ evento (Apollo) e le superfici (`CORR-2`).

### Added — CORR-1 (motore di correlazione sui contratti condivisi, primo slice)

- Nuovo motore puro e offline `vulcan.correlate.correlate_findings` sul contratto
  condiviso `olympus.finding`: deriva due relazioni deterministiche —
  **asset-overlap** (stesso asset riportato da ≥2 tool source distinti) e
  **shared-cve** (stessa CVE su ≥2 asset distinti). Ogni correlazione è tracciabile
  (`members`, `sources`), motivata (`reason`), graduata (`confidence`) e con classe
  epistemica condivisa con `EXPL-1`: join su identità → `deterministic_result`,
  **mai** ipotesi né affermazione di compromissione. Contratti versionati
  `olympus.correlation` / `olympus.correlations` 1.0.0 pubblicati nel catalogo JSON
  Schema (golden) con test di round-trip; CLI `olympus vulcan correlate`
  (tabella / `--format json`). Decisione Knowledge Graph documentata in
  `docs/correlation.md` (no graph DB dedicato ora, con motivazioni). ROADMAP
  `CORR-1` → parziale.

### Added — EXPL-1 (JSON Schema della spiegazione nel catalogo contratti)

- Pubblicati nel catalogo contratti (`schema_catalog`, golden in `schemas/`) i due
  contratti versionati della spiegabilità: `olympus.finding-explanation` 1.0.0 e
  `olympus.finding-explanations` 1.0.0, tramite i modelli Pydantic canonici
  `FindingExplanationDocument` / `FindingExplanationsDocument` (JSON Schema
  draft 2020-12, `extra="forbid"`). Un test di **round-trip** assicura che
  l'output `to_dict` del core puro valida e ri-serializza identico contro lo schema
  pubblicato — schema e core non possono divergere — e che un campo sconosciuto è
  rifiutato. Chiude il punto "JSON Schema versionato nel catalogo contratti"
  di `EXPL-1`.

### Added — EXPL-1 (riferimenti ATT&CK nella spiegazione del finding)

- La spiegazione del finding ora include i **riferimenti ATT&CK** derivati dal CWE
  tramite la tabella rivista `vulcan.attack` (CWE→ATT&CK), come classe epistemica
  **`suggested_correlation`** — la tecnica che un attaccante *userebbe* contro
  quella classe di debolezza, **mai** osservazione di sfruttamento. Esposti come
  statement classificato e come campo strutturato `attack` nel contratto
  `olympus.finding-explanation` (con provenienza `automatic`/`reviewed`, confidence
  e rationale), con caveat esplicito. Propagato identico a CLI, API
  (`POST /api/v1/vulcan/explain`, `openapi.json` rigenerato) e companion del report
  (parità invariata). Dà un produttore reale alla classe `suggested_correlation` e
  una fixture che un singolo finding copre `observed_evidence` +
  `deterministic_result` + `inference` + `suggested_correlation`. ROADMAP `EXPL-1`:
  resta il JSON Schema nel catalogo contratti e provenance/engine-run evidence.

### Fixed — compatibilità Typer (CLI forms / TUI)

- Pin `typer<0.29` in `pyproject.toml`. Typer 0.29 ha sostituito i parametri Click
  eager con una rappresentazione interna lazy (`type_descriptor` /
  `AdapterRuntimeParam`) che non espone più `parameter.type`, rompendo
  l'introspezione dell'albero comandi in `olympus.cli_forms` e nella TUI (21 test
  rossi su `test_cli_forms.py`/`test_tui.py`). Il codice non modificato dipende da
  quel contratto Click; il cap ripristina il verde su tutto il repo finché
  l'introspezione non sarà portata alla nuova API. Deriva da dipendenza upstream,
  non da una modifica del prodotto.

### Added — EXPL-2 (spiegazione del finding su API e report, con parità tra superfici)

- Export nei **report Vulcan**: `olympus vulcan report --explanations PATH` scrive
  un documento companion versionato `olympus.finding-explanations` accanto al
  report JSON — una spiegazione per finding riportato, nell'ordine ranked del
  report — senza modificare il modello `SecurityReport`. Helper puro
  `vulcan.explain.explanations_document`. **Test di parità** esteso: CLI, API,
  companion del report e core (`explain_finding`) producono la stessa spiegazione
  per lo stesso finding. ROADMAP `EXPL-2`: resta solo la Web UI (via `WEB-8`).

- Nuovo endpoint API `POST /api/v1/vulcan/explain` (scope `findings:read`):
  prende un `olympus.finding` e restituisce lo stesso contratto
  `olympus.finding-explanation` reso dalla CLI `olympus vulcan explain`, tramite
  l'unico core `vulcan.explain.explain_finding`. Trasformazione **pura e offline**
  (nessuna scansione, nessuna richiesta di rete dal server). **Test di parità** che
  API, CLI e core producono la medesima spiegazione per lo stesso finding, così
  nessuna superficie può divergere; scope `findings:read` applicato (403 senza, 401
  senza credenziale). `openapi.json` rigenerato. ROADMAP `EXPL-2` → parziale
  (restano l'export nei report Vulcan e la Web UI via `WEB-8`).

### Added — EXPL-1 (classi epistemiche e contratto versionato di spiegabilità)

- Tassonomia epistemica condivisa `core.enums.EpistemicClass` (`observed_evidence`
  · `deterministic_result` · `inference` · `suggested_correlation` ·
  `unverified_hypothesis`), base comune per spiegabilità (`EXPL-1`) e correlazione
  (`CORR-1`). La spiegazione del finding è ora un **contratto versionato**
  (`olympus.finding-explanation` 1.0.0) in cui **ogni claim porta la sua classe
  epistemica**: evidenza allegata/KEV/CVSS/EPSS e identificatori da campo
  strutturato sono `observed_evidence`; un id CVE/CWE **derivato da testo libero**
  scende a `inference`; il punteggio di rischio è `deterministic_result` e **mai**
  un'osservazione. Nuovo test di contratto che un valore derivato non possa essere
  presentato come osservazione (l'invariante centrale di `EXPL-1`/`CORR-1`). La CLI
  `olympus vulcan explain` mostra ogni claim con la sua classe. ROADMAP `EXPL-1`
  resta parziale (restano JSON Schema nel catalogo contratti, provenance/ATT&CK e
  fixture per classe).

### Added — EXPL-1 (shared finding-explainability contract, first slice)

- Core condiviso `vulcan.explain.explain_finding` → `FindingExplanation`: spiega,
  in modo identico per ogni superficie, perché un finding è segnalato, perché quel
  rischio e con quale affidabilità. Derivato **solo** dai campi del finding
  (nessuna scansione, nessuna rete, nulla di inventato). Il razionale del rischio è
  ricostruito dalle stesse costanti del punteggio — `SEVERITY_RISK_BASE`,
  `KEV_RISK_FLOOR`, `CONFIDENCE_RISK_MODIFIER`, ora costanti pubbliche in
  `core.models` e unica fonte anche per `Finding.risk_score` — così punteggio e
  spiegazione non possono divergere; un solo fattore è `decisive`, e un'escalation
  KEV/EPSS lo è solo se ha davvero alzato il punteggio. CLI `olympus vulcan explain`
  (blocchi testuali o `--format json` col contratto completo), findings in ordine
  di rischio decrescente.

### Changed — QA (copertura di mutazione dello spacchettamento evidenze protette)

- Rafforzata la copertura di mutazione di `olympus.minerva.vault._unpack`
  (47% → **80%**), il decoder che autentica una evidenza protetta prima di
  restituirla: framing/`_MAGIC`, limiti della lunghezza header, parse dei
  metadata, `content_length` e **digest SHA-256** di integrità. Il test del gate
  colpiva solo i primi controlli di framing con payload corti; ora costruisce un
  frame valido (via `_pack`) e lo manomette per ogni invariante — header length 0
  e oltre il massimo, header da 1 byte che non è JSON valido, metadata non-JSON,
  `content_length` non corrispondente, e **stesso contenuto-length ma digest
  diverso** (manomissione dell'integrità) — asserendo il *messaggio* specifico di
  ciascun ramo, così un mutante che instrada un input al ramo sbagliato o azzera
  la diagnostica viene ucciso. I sopravvissuti residui sono mutanti equivalenti
  (`int.from_bytes` senza `"big"` = default già big in 3.11+; confronti al limite
  esatto non costruibili con payload validi) o wrapper di messaggio. Nessun
  cambiamento al codice di produzione.

### Changed — QA (copertura di mutazione dell'enforcement dello scope)

- Rafforzata la copertura di mutazione di `olympus.athena.scope._reject_out_of_scope`
  (50% → **80%**), il gate che rifiuta i bersagli fuori dall'ambito autorizzato. Il
  test del gate usava un unico dominio già normalizzato, lasciando non testata la
  **normalizzazione del lato `allowed`** (spazi/maiuscole/punto finale) e quella del
  lato **host** (quest'ultima mai esercitata via `ensure_target_allowed` perché
  `host_of` pre-normalizza). Aggiunto un test che chiama il gate direttamente con un
  host non normalizzato (`Example.COM.` in ambito) e usa una entry di scope
  loosely-written (`" EXAMPLE.COM. "`), verificando match esatto e di dominio padre
  senza allargare l'ambito. I sopravvissuti residui sono mutanti equivalenti
  (`rstrip(".")` ≡ `rstrip("X.")` su stringhe già minuscole) o sul solo testo del
  messaggio. Nessun cambiamento al codice di produzione.

### Changed — QA (copertura di mutazione del confine di autorizzazione del manifest)

- Rafforzata la copertura di mutazione delle due funzioni di **autorizzazione**
  dell'engagement manifest — `EngagementManifest.authorizes` (38% → **73%**) e
  `SignedEngagementManifest.authorize` (45% → **69%**) — il confine che decide se
  una scansione è autorizzata (firma, scope, tempo, tecnica, revoca, classe di
  rischio). Il test del gate copriva solo happy-path, target fuori-scope, tempo
  scaduto e firma con chiave sbagliata; ora fissa anche: tecnica non autorizzata,
  istante **prima** della finestra di validità, `now` senza timezone → `ValueError`,
  **revoca** per digest/`manifest_id`/`engagement_id` e la validazione della lista
  di revoca (niente stringa nuda, voci vuote o non-stringa), e il **tetto di
  rischio** (`allowed_risk`: un'operazione oltre il tetto è rifiutata, entro è
  consentita). I sopravvissuti residui sono mutanti equivalenti
  (`astimezone(None)` = stesso istante) o sul solo testo dei messaggi d'errore.
  Nessun cambiamento al codice di produzione.

### Changed — QA (copertura di mutazione al 100% per `safe_terminal_text`)

- Rafforzata la copertura della funzione di sicurezza del terminale
  `olympus.core.execution.safe_terminal_text` (confine del mutation gate): il test
  del gate non fissava la sostituzione di CR/LF/TAB con uno **spazio** (né il join
  a singolo spazio), lasciando sopravvivere 7 mutanti (score 71%). Aggiunta
  un'asserzione di uguaglianza esatta (`"a\rb\nc\td  e"` → `"a b c d e"`) che pinna
  la proprietà anti-forging (i separatori di riga diventano spazi *prima* dello
  strip dei controlli, così i token restano separati e non fusi/cancellati): tutti
  i 24 mutanti ora uccisi (**100%**). Nessun cambiamento al codice di produzione;
  aggiunto anche un test unitario diretto in `tests/unit/test_core_execution.py`.

### Fixed — CLI (render_table: una cella non-stringa non fa più crashare il formatter)

- `olympus.core.output.render_table` (il formatter tabellare condiviso da tutti i
  comandi CLI) passava ogni cella direttamente a `safe_terminal_text`, che assume
  una `str`: una cella non-stringa (un conteggio `int`, `None`) faceva sollevare
  `AttributeError` e **crashare l'intero comando**. Ora le celle sono coercite con
  `str()` prima della sanificazione, esattamente come già fa `render()`, così uno
  scivolone di tipo di un chiamante degrada con grazia invece di interrompere
  l'output. Nessun cambiamento per le celle già stringa. Regressione in
  `tests/unit/test_core_output.py`.

### Fixed — SEC (hermes secret-scanner: righe `++`/`--` non più scartate — evasione/falso negativo)

- `olympus.hermes.scanner._scan_git_patch` escludeva dal contenuto le righe che
  iniziano con `+++`/`---` (senza spazio) per distinguerle dagli header di file.
  Ma gli header veri `+++ `/`--- ` (con **spazio finale**) sono già consumati a
  monte: la guardia scartava quindi una **riga di contenuto** il cui testo inizia
  con `++` (patch line `+++…`) o una riga rimossa che inizia con `--` (patch line
  `---…`), **mancando silenziosamente un segreto** su quella riga — un falso
  negativo/evasione in uno scanner di segreti. Rimossa la guardia ridondante:
  ogni riga `+`/`-` residua è contenuto di hunk e viene scansionata; gli header
  con spazio restano consumati e non scansionati. Regressione in
  `tests/unit/test_hermes.py` (chiavi distinte su righe `++`, normale e `--`).

### Fixed — SEC (hermes secret-scanner: provenienza corretta dei segreti in file eliminati)

- `olympus.hermes.scanner._scan_git_patch` (scansione dei segreti nella history
  Git) ricavava il percorso del file solo dall'header `+++ b/<path>`. Per un file
  **eliminato** quell'header è `+++ /dev/null`, quindi `current_path` restava
  quello del file precedente del diff (o `"unknown"`): un segreto nelle righe
  rimosse di un file eliminato veniva attribuito al **file sbagliato**, e il
  percorso errato inquinava anche il `fingerprint_scope` (dedup/baseline). Il
  segreto era comunque rilevato (nessun falso negativo), ma con provenienza
  fuorviante per il triage/la remediation di una credenziale trapelata. Ora il
  parser traccia `old_path` (da `--- a/<path>`) e `new_path` separatamente e
  attribuisce ogni riga rimossa al vecchio file e ogni riga aggiunta al nuovo —
  corretto anche per i rename. I finding su file modificati sono invariati; i
  fingerprint cambiano solo per i casi prima mal-attribuiti (file eliminati e
  rinominati). Regressione in `tests/unit/test_hermes.py`.

### Fixed — SEC (legacy VAP import: un `id` ostile fallisce fail-closed, non crasha)

- `olympus.themis.legacy_vap` importa uno **SQLite legacy esterno non fidato**.
  `_scan_inventory` leggeva l'id con `int(row["id"])`; poiché SQLite è tipizzato
  dinamicamente, un database ostile o corrotto può contenere un `id` NULL
  (→ `TypeError`), testo/blob non numerico (→ `ValueError`) o float anche se la
  colonna esiste. Quelle eccezioni **sfuggivano** al contratto d'errore del
  modulo (`LegacyVapSnapshotError`, catturato dai chiamanti) — il `try` di import
  cattura solo `sqlite3.DatabaseError` e per il resto rilancia grezzo — facendo
  **crashare l'import** invece di fallire fail-closed con un errore di dominio
  chiaro. Nuovo helper `_legacy_scan_id` che accetta solo un intero (o stringa
  numerica) e altrimenti solleva `LegacyVapSnapshotError`. I nuovi artefatti di
  snapshot sono ripuliti in rollback come per ogni altra riga invalida.
  Regressione (NULL/testo/blob/float) in `tests/unit/test_themis_legacy_vap.py`.

### Fixed — TOOLS-4.4 (wapiti: un `level` malformato non fa più crashare il parse)

- `olympus.themis.adapters.wapiti` calcolava la severità con
  `int(item.get("level", 1) or 1)`. Un report malformato con `level` di tipo
  lista/oggetto fa sollevare a `int()` un **`TypeError`** (non un `ValueError`),
  che **sfugge** al confine dell'adapter (`run()` cattura solo `ParseError`/
  `ValueError`) e fa **crashare il run** invece di fallire fail-closed. L'output
  dello scanner è input non fidato, quindi è una violazione del contratto di
  stato canonico (TOOLS-4.4). Nuovo helper `_level_value` che coerce il livello a
  int solo quando è numerico (int/float/stringa numerica, `bool` escluso) e
  altrimenti ricade su `INFO`, come qualunque livello non riconosciuto: nessun
  crash, nessun report valido annullato per un singolo campo errato. Regressione
  in `tests/unit/test_themis_output_grammar.py`; i livelli validi 1–4 restano
  mappati su LOW/MEDIUM/HIGH/CRITICAL.

### Fixed — SEC (redazione argv: segreti dentro valori di header/form)

- `olympus.core.execution.redact_arguments` (argv display-safe, salvato in
  `ScanResult.command`) non lascia più in chiaro un segreto contenuto nel
  **valore** di un header o di un body passato come argomento, quando il nome
  dell'opzione non è esso stesso sensibile: `-H 'Authorization: Bearer <tok>'`,
  `--header=Cookie: SESSIONID=…`, `--data=user=admin&token=…`. Prima il ramo
  pass-through applicava solo `safe_terminal_text` (redazione dei soli URL), così
  il segreto nell'header sopravviveva.
- La logica di redazione delle assegnazioni header-style è stata **estratta in
  `olympus.core.execution.redact_assignments`** (fonte unica, predicato
  `is_sensitive_key`, regex lineare ReDoS-safe) e ora è condivisa tra
  `redact_arguments` e le evidenze Themis (`themis/base._evidence`), che prima ne
  avevano una copia locale (`_SECRET_ASSIGNMENT`). La classe-valore esclude ora
  anche `&`, così i parametri form/query sono redatti singolarmente. `redact_text`
  e `safe_terminal_text` restano invariati (solo URL), per non over-redigere la
  prosa di display di Olympus. Regressione in `tests/unit/test_core_execution.py`.

### Fixed — SEC (redazione audit strutturato: segreti URL nel testo libero)

- `olympus.core.execution.redact_mapping` (il redattore dei record di audit
  strutturati — `StructuredAuditRecord.metadata`, scritto da API/Web/jobs/CLI)
  non perde più un segreto contenuto in un **URL annidato in un valore di testo
  libero** sotto una chiave non sensibile (es. `{"detail": "scanner fetched
  https://api/?api_key=…"}`). `_redact_value` rediggeva le stringhe con
  `redact_url`, che riscrive solo una stringa che *è* un URL, lasciando in chiaro
  un URL dentro una frase; ora usa `redact_text`, che redige ogni URL trovato nel
  testo ed è un superset di `redact_url` per una stringa che è già un URL (nessuna
  sotto-redazione, testo non-URL invariato). Allinea il percorso di audit al
  redattore delle evidenze Themis. Regressione in
  `tests/unit/test_core_execution.py`; mutation gate (`x_redact_mapping`) verde.

### Fixed — SEC (redazione segreti nelle evidenze Themis: fughe e coerenza)

- `olympus.themis.base._evidence` (la cattura redatta di stdout/stderr degli
  scanner, salvata come `raw_evidence`) non perdeva più segreti che il percorso
  di audit strutturato considera sensibili. La vecchia regex `_SECRET_ASSIGNMENT`
  usava confini di parola (`\b`) e un'alternanza fissa di keyword, così **tre
  classi di segreto sopravvivevano** nelle evidenze: (1) i valori JSON quotati
  `"api_key": "…"` / `"access_token": "…"` (le virgolette e i due punti rompevano
  il separatore); (2) i nomi composti il cui termine sensibile non è a inizio
  identificatore (`aws_secret_access_key`, `refresh_token`, `client_secret`),
  che `is_sensitive_key` — usato da `redact_mapping`/`redact_arguments` — redige
  invece sempre; (3) i crumb successivi di un header `Cookie` multi-valore. Ora la
  redazione delle evidenze decide la sensibilità del *nome* con lo **stesso
  predicato** dell'audit (`is_sensitive_key`, promosso da `_sensitive_key` a API
  pubblica e unica fonte di verità), così un nome redatto in un percorso non resta
  mai in chiaro nell'altro.
- La nuova regex del nome è **ancorata a inizio-segmento con look-behind** e resta
  strettamente **lineare**: il redattore scandisce l'intero output non fidato
  (fino a `max_output_bytes`, milioni di byte) *prima* del troncamento, quindi un
  pattern con backtracking catastrofico sarebbe un ReDoS innescabile dal target.
  Regressioni + guardia di linearità in `tests/unit/test_themis_execution.py`;
  nessuna over-redazione dei campi non sensibili.

### Added — TOOLS-4 (engines list: output JSON come contratto versionato)

- `olympus engines list --format json` emette ora il **contratto versionato**
  `olympus.engine-list` 1.0.0 (`EngineListReport` con `schema_name`/`schema_version`
  e una lista `engines` di voci tipizzate: engine, category, maturity, mandatory,
  distribution, pinned_version, commit, adapter, in_scanner_image) invece di una
  lista JSON nuda. Pubblicato nel catalogo (`schemas/contracts/olympus.engine-list/
  1.0.0.schema.json`, 28 contratti totali) con direzione `output`. Con questo i tre
  comandi `engines list|doctor|preflight` espongono tutti output machine-readable
  contrattuali per l'automazione CI/CD. La logica è in `engines/listing.py`
  (`build_list_report`, puro); la tabella è invariata. **Breaking** (solo output
  JSON di `list`): i consumatori leggono ora `engines` invece dell'array top-level.
  Regressioni in `tests/unit/test_engine_doctor.py`.

### Fixed — SEC-4.2 (audit required-check: valutare l'ultimo run, non «uno qualsiasi»)

- `scripts/audit_required_checks.py` valuta ora ogni check richiesto in base al suo
  **run più recente** (per `started_at`, tie-break `id`), come fa GitHub, invece di
  considerarlo soddisfatto se *un qualsiasi* run era verde. Con la logica precedente
  (`any(conclusion == "success")`) un check il cui ultimo run era **failure** ma con
  un run precedente **success** veniva dichiarato PASS dall'audit post-merge, mentre
  GitHub lo considera rosso: una perdita di fedeltà fail-closed del gate. Ora un
  re-run fallito successivo prevale (→ non soddisfatto, `terminal_failure`), e un
  re-run riuscito successivo soddisfa il check. Nessun caso a run singolo cambia
  comportamento. Regressioni in `tests/unit/test_required_checks_audit.py`.

### Added — TOOLS-4.1 (engines preflight: output JSON come contratto versionato)

- `olympus engines preflight --format json` emette ora il **contratto versionato**
  `olympus.engine-preflight` 1.0.0 (`EnginePreflightReport` con `schema_name`/
  `schema_version`) invece di un dizionario ad-hoc. Il report porta `required`,
  `ready`, `exit_code` e `blocking` arricchito (per ogni engine bloccante:
  `name`, `state`, `detail`, `install_command`), così un gate CI/automazione può
  pinnare nome e versione e sapere esattamente cosa manca e come installarlo.
  Pubblicato nel catalogo (`schemas/contracts/olympus.engine-preflight/1.0.0.schema.json`,
  27 contratti totali) con direzione `output`. Regressioni in
  `tests/unit/test_engine_preflight.py`; gate `export_schema_catalog.py --check`.

### Added — TOOLS-4.2 (engines doctor: output JSON come contratto versionato)

- `olympus engines doctor --format json` emette ora un **contratto versionato**,
  `olympus.engine-doctor` 1.0.0 (modello Pydantic `EngineDoctorReport` con
  `schema_name`/`schema_version`), invece di un dizionario ad-hoc. Lo schema è
  pubblicato nel catalogo (`schemas/contracts/olympus.engine-doctor/1.0.0.schema.json`,
  26 contratti totali) con direzione `output`, così un consumatore CI/CD può pinnare
  nome e versione e rifiutare un report incompatibile. I campi del report (engines,
  blocking, optional_missing, exit_code) sono invariati; si aggiungono solo
  `schema_name` e `schema_version`. Regressioni in `tests/unit/test_engine_doctor.py`;
  gate `export_schema_catalog.py --check`.

### Added — TOOLS-4.2 (engines doctor: prerequisiti runtime di comando)

- Nuovo campo opzionale del manifest engine `requires_commands`: i comandi di
  sistema ausiliari che un engine invoca a runtime oltre al proprio eseguibile
  (solo nomi, mai path o command line). `engines doctor` / `inspect_engine`
  verifica ora che ogni comando dichiarato sia su `PATH` — dopo i controlli di
  presenza, versione, commit e dati — e riporta il nuovo stato
  **`prerequisite-missing`** quando ne manca uno. Lo stato è non-ok, quindi
  **blocca sotto `--strict`** (e il preflight non considera «pronto» un engine
  presente ma privo dei suoi prerequisiti): un engine installato ma inutilizzabile
  non si legge più come pronto (fail-closed). Primo caso reale popolato: `testssl`
  dichiara `hexdump`. I 23 manifest che non dichiarano il campo restano invariati.
  Regressioni in `tests/unit/test_engine_doctor.py`.

### Fixed — TOOLS-4.4 (commix: un errore di connessione non si legge come assenza di command injection)

- L'adapter commix (`themis.adapters.commix`), derivato da sqlmap, applica ora lo
  stesso schema fail-closed dell'adapter sqlmap. Una riga `[critical]` di
  connessione/accesso (`unable to connect`, `connection timed out`,
  `unable to resolve`, …) significa che commix non ha testato il target → il run è
  **`failed`** se non ci sono finding, **`partial`** se qualche finding è comunque
  presente. Il `[critical]` legittimo di commix «All tested parameters do not
  appear to be injectable» **resta un esito pulito** (nessun falso fallimento).
  Regressioni in `tests/unit/test_themis_adapters_dirsearch_commix.py`.

### Fixed — TOOLS-4.4 (wpscan: una scansione abortita non si legge come WordPress pulito)

- L'adapter wpscan (`themis.adapters.wpscan`) riconosce ora il campo `scan_aborted`.
  WPScan emette un JSON valido contenente solo `scan_aborted` (e il banner) quando
  non ha potuto valutare il sito — target non WordPress, accesso bloccato,
  rate-limit, errore — senza alcun contenitore di vulnerabilità. Prima questo si
  leggeva come «nessuna vulnerabilità WordPress» su un sito **mai valutato**; ora il
  run **fallisce fail-closed** (`ParseError`) riportando il motivo di WPScan, invece
  di apparire pulito. Un report normale (senza `scan_aborted`) resta invariato.
  Regressioni in `tests/unit/test_wpscan_adapter.py`.

### Fixed — TOOLS-4.4 (sqlmap e nikto: un errore di scansione non si legge come target pulito)

- Due adapter a exit-code (`themis.adapters.{sqlmap,nikto}`) seguono ora la
  grammatica rigorosa TOOLS-4.4, evitando che un errore di scansione produca zero
  finding letti come «nessuna vulnerabilità».
  - **sqlmap**: una riga `[CRITICAL]` di connessione/accesso (`unable to connect`,
    `connection timed out`, `unable to resolve`, …) significa che il target non è
    stato testato → **`failed`** se non ci sono finding, **`partial`** se qualche
    finding è comunque presente. Il `[CRITICAL]` legittimo di sqlmap «all tested
    parameters do not appear to be injectable» **resta un esito pulito** (nessun
    falso fallimento).
  - **nikto**: il run diventa **`partial`** quando il summary riporta `N error(s)`
    con N>0 (alcune richieste non completate) o quando è stato interrotto
    (`Scan terminated`, es. cutoff `-maxtime`); un summary con `0 error(s)` e scan
    completo resta un esito pulito.
  - Regressioni in `tests/unit/test_themis_execution.py`.

### Fixed — TOOLS-4.4 (whatweb: la copertura multi-riga non va più persa in silenzio)

- L'adapter whatweb (`themis.adapters.whatweb`) analizza ora **tutte** le righe di
  fingerprint, non solo la prima. whatweb emette una riga per URL del target: su un
  redirect (`301`→`200`) il parser leggeva solo la riga del redirect e scartava in
  silenzio quella della pagina finale, così un target che divulga tecnologie poteva
  leggersi come «nessuna tecnologia». Ora ogni riga con un fingerprint viene letta e
  le divulgazioni identiche sono de-duplicate (lo stesso banner su redirect e pagina
  finale è riportato una volta sola). Invariato: output senza alcuna riga di
  fingerprint → `failed` (`ParseError`), mai letto come target pulito. Regressioni in
  `tests/unit/test_themis_execution.py`. Con questo i **6/13 adapter non-mandatory**
  seguono la grammatica TOOLS-4.4 (restano i 7 a exit-code).

### Fixed — TOOLS-4.4 (wapiti, wafw00f, testssl: output inatteso/incompleto non si legge come run pulito)

- Tre adapter non-mandatory a report JSON (`themis.adapters.{wapiti,wafw00f,testssl}`)
  seguono ora la grammatica rigorosa TOOLS-4.4.
  - **wapiti** (report JSON): una categoria il cui valore non è una lista di
    finding, e un finding che non è un oggetto, sono conteggiati come **record
    scartati** → run **`partial`** (exit 5) via `coverage_loss`.
  - **wafw00f** (array JSON): un root JSON che non è un array ora è **`failed`**
    (prima letto come «nessun WAF»); un elemento non-oggetto è conteggiato come
    scartato → **`partial`**; `detected:false` resta un esito legittimo.
  - **testssl** (array JSON): un root non-array è **`failed`**; le righe
    informative `OK`/`INFO`/`DEBUG` (check superati) restano rumore atteso, mentre
    una riga di errore o di livello sconosciuto (es. `FATAL`, errore di scansione)
    è conteggiata come scartata → **`partial`**.
  - Regressioni in `tests/unit/test_themis_output_grammar.py`.

### Fixed — TOOLS-4.4 (katana e dalfox: output inatteso non si legge come run pulito)

- Gli adapter non-mandatory **katana** e **dalfox** (`themis.adapters.{katana,dalfox}`)
  seguono ora la grammatica rigorosa TOOLS-4.4.
  - **katana** (crawler JSONL, `-jsonl -silent -no-color`): una riga non-JSON su
    stdout e un record JSONL senza `endpoint` (non è un record di crawl) sono
    conteggiati come **record scartati** (`_skipped_records`) → run **`partial`**
    (exit 5) via `coverage_loss`. Resta `failed` l'output che non contiene alcun
    crawl record (strumento sbagliato/errore); un crawl che non raggiunge nulla
    resta un esito vuoto legittimo.
  - **dalfox** (array JSON, `--format json`): il padding `[{}]` del target pulito
    resta un esito pulito (mai conteggiato); ogni altro elemento dell'array privo
    di `payload`, o non-oggetto, è conteggiato come scartato → run **`partial`**.
    Resta `failed` l'output privo di array JSON.
  - Regressioni in `tests/unit/test_themis_adapters_projectdiscovery.py`.

### Fixed — TOOLS-4.4 (httpx: un errore su stdout o un record non-probe non si legge come run pulito)

- L'adapter httpx (`themis.adapters.httpx`) non scarta più in silenzio l'output
  inatteso. httpx gira con `-json -silent -no-color`, quindi stdout trasporta solo
  record JSONL del probe: una **riga non-JSON** su stdout (un diagnostico o un
  errore) e un **record JSONL che non è un probe** (privo di `url`) sono ora
  conteggiati come **record scartati** (`_skipped_records`) e riportati da
  `coverage_loss` → il run diventa **`partial`** (exit 5) con motivo esplicito,
  invece di passare inosservati e lasciar leggere il target come «pulito». Restano
  invariati: un output **senza alcun probe** → `failed` (collisione con il binario
  `httpx` della libreria Python, messaggio dedicato); un probe **`failed:true`** →
  esito legittimo di host non raggiungibile, non uno scarto (nessun falso parziale).
  Regressioni in `tests/unit/test_themis_adapters_projectdiscovery.py`. Con questo,
  i **3/3 adapter mandatory** (nmap, nuclei, httpx) seguono la grammatica TOOLS-4.4.

### Fixed — TOOLS-4.4 (nmap: una scansione fallita o incompleta non si legge come target pulito)

- L'adapter nmap (`themis.adapters.nmap`) distingue ora gli stati canonici invece
  di restituire «zero porte aperte» per qualunque output ben formato. nmap può
  **uscire 0 e dichiarare il fallimento** nel suo trailer
  (`<runstats><finished exit="error" errormsg="…">`): questo è un **errore noto**
  e rende il run **`failed`** riportando l'`errormsg` di nmap. Un **XML valido ma
  non-`<nmaprun>`** (strumento sbagliato sul `PATH`, documento d'errore) → `failed`,
  mai letto come target pulito. Una scansione **senza trailer di successo**, con
  l'host `state != "up"` (down/unknown) o **senza alcun record host** per il target
  → **`partial`** (exit 5) tramite il nuovo `coverage_loss`, perché in quei casi
  «nessuna porta aperta» non è un risultato affidabile. Una scansione pulita e
  completa (exit `success`, host `up`) resta invariata (nessun falso parziale).
  Regressioni in `tests/unit/test_nmap_output_grammar.py`. ROADMAP `TOOLS-4.4`
  (migrati 2/3 adapter mandatory: nmap, nuclei).

### Fixed — TOOLS-4.4 (nuclei: nessun errore su stdout si legge come run pulito)

- L'adapter nuclei (`themis.adapters.nuclei`) non ignora più in silenzio le righe
  non-JSON su stdout. `nuclei` gira con `-jsonl -silent`, quindi stdout trasporta
  solo record JSONL: una riga non vuota che non inizia con `{` è ora conteggiata
  come **record scartato** (`_skipped_records`), esattamente come un record JSON
  malformato. Di conseguenza un errore o un diagnostico stampato per errore su
  stdout (es. `[ERR] rate limit exceeded`) rende il run **`partial`** (exit 5) con
  motivo esplicito, invece di passare inosservato e lasciar leggere il target come
  «pulito». I diagnostici legittimi restano attesi su stderr; il comportamento già
  esistente per output senza alcun oggetto JSONL (`ParseError` → `failed`) è
  invariato. Nessun cambiamento alla superficie CLI. ROADMAP `TOOLS-4.4` (slice
  nuclei).

### Added — VAL-1 (finding lifecycle across the assessment history)

- Motore di lifecycle dei finding `vulcan.lifecycle.classify_lifecycle` e CLI
  `olympus vulcan lifecycle`: classifica i finding dell'ultimo snapshot contro
  l'intera storia ordinata in **nuovi / persistenti / ricomparsi / risolti**.
  «Ricomparso» (presente ora, assente nello snapshot precedente, visto in uno
  precedente) è derivato dallo storico e dall'identità logica condivisa
  (`finding_fingerprint`), **senza** introdurre un nuovo stato canonico sul
  finding; porta `absent_for` e il delta di severità dall'ultima comparsa. Puro,
  offline e deterministico, riusa identità, folding e ordinamento (`rank_key`,
  ora pubblico) di `vulcan.compare`/`vulcan.trend`. Exit code `1` quando l'ultimo
  run introduce finding nuovi o ricomparsi, `0` altrimenti. ROADMAP `VAL-1` →
  parziale.

### Added — API-4 (fail-closed CORS/origin policy)

- Policy CORS *fail-closed* sull'API Themis: `ApiSettings.cors_allowed_origins`
  e il flag ripetibile `olympus themis api --cors-allow-origin`. Di default non
  viene emesso alcun header `Access-Control-Allow-Origin`, così nessun sito
  cross-origin può leggere una risposta. Gli origin sono una allowlist esatta
  `scheme://host[:port]` (`http`/`https`, niente path/query/fragment/userinfo/
  slash finale); il wildcard `*` è rifiutato in `validate()` all'avvio e l'origin
  non è mai riflesso. Le credenziali sono ammesse solo contro l'allowlist
  esplicita, con metodi (`GET`, `POST`) e header consentiti ristretti. ROADMAP
  `API-4` → parziale.

### Added — BLUE-2 (SIEM transport boundary)

- Porta Python di dispatch SIEM `apollo.dispatch.deliver_alerts` per Splunk HEC,
  Elasticsearch `_bulk` e Azure Monitor/Sentinel: `SiemTransport` iniettato,
  `ExecutionPolicy` autorizzata, approval reference, gate scope destinazione,
  credenziali solo da env `OLYMPUS_SIEM_*`, limiti payload/response e controllo
  degli esiti applicativi HEC/Elastic. Test offline via fake transport.
  Nessun trasporto HTTP live o opzione CLI di invio attivata: serve prima
  adapter e validazione in laboratorio autorizzato.

### Added

- **BLUE-2 — Microsoft Sentinel / Azure Monitor export offline:** `apollo test` e
  `apollo run` accettano `--sentinel PATH` e producono un array JSON di record
  per la Logs Ingestion API, con campi stabili per DCR e tabella custom.
  Scrittura atomica con permessi `0o600`, nessuna rete o credenziale.
  Test di contratto, escaping, input vuoto e integrazione CLI. Il dispatch live
  resta separato e subordinato a scope e autorizzazione.

### Security

- **Supply chain: versione di gitleaks allineata tra pre-commit e CI.** Il hook
  pre-commit usava `v8.18.4` mentre la scansione CI bloccante girava su `v8.28.0`: due
  versioni (e rule set) diverse dello stesso scanner di segreti tra controllo locale e
  gate CI, con il rischio che un segreto colto da uno sfugga all'altro. Pre-commit
  allineato a `v8.28.0` (la versione, più recente, già usata in CI). Nuova guardia
  `tests/unit/test_threat_model.py::test_gitleaks_version_is_consistent_between_pre_commit_and_ci`
  impedisce il futuro disallineamento.

- **CI: `GITHUB_TOKEN` least-privilege anche in `ci.yml`.** Il workflow `ci.yml` era
  l'unico senza un blocco `permissions` **top-level**: i suoi job ereditavano lo scope
  di default del token del repository (potenzialmente con permessi di scrittura non
  necessari). Aggiunto `permissions: contents: read` a livello di workflow (come già in
  `codeql.yml`/`docker-build.yml`/`labels.yml`); il job di upload SARIF mantiene la sua
  elevazione per-job `security-events: write`. Nuova guardia di regressione
  `tests/unit/test_threat_model.py::test_every_workflow_sets_least_privilege_token_permissions`
  impone a ogni workflow un `permissions` top-level con `contents: read`.

### Fixed

- **Docs: il README dichiarava 15 engine nativi invece di 16.** La riga Themis del
  README (`Native for N of 24 catalogued engines`) era rimasta a `15` dopo l'aggiunta
  del 16° adapter nativo. Corretta a `16` (conteggio reale verificato via
  `resolve_adapter` e dai manifest con `[adapter]`). Nuova guardia di regressione
  `tests/unit/test_themis_scanners.py::test_readme_native_engine_count_matches_reality`
  lega il numero del README al conteggio reale, così un nuovo adapter deve aggiornare
  il claim e non può più divergere in silenzio. Il claim è stato aggiunto anche al
  **README italiano** (`Nativo per 16 dei 24 motori`), mantenuto in parità EN/IT, e la
  guardia ora verifica entrambe le lingue.
- **Supply chain: gli hint d'installazione degli engine derivano dal pin del
  manifest (`TOOLS-4`).** `ScannerAdapter.install` non è più una stringa scritta a
  mano ma è derivato da `engine.toml` tramite `olympus.engines.loader.install_hint`
  (singola fonte di verità). Elimina i riferimenti **mobili** `@latest` mostrati
  all'operatore per `nuclei`/`httpx` (entrambi `mandatory`), `katana` e `dalfox`, e
  il suggerimento **errato** `pip install commix` (su PyPI `commix` è un pacchetto
  di terze parti, non `commixproject/commix`: rischio di dependency-confusion); ora
  l'hint è il comando esatto e pinnato che la build verifica. Gli hint non possono
  più divergere dal pin. **Esteso al catalogo** `olympus.integrations.scanners`:
  anche `ScannerSpec.install` (mostrato da `olympus themis scanners`) deriva ora dal
  pin del manifest, chiudendo gli stessi riferimenti non pinnati e i suggerimenti al
  pacchetto PyPI errato per `commix` e `theHarvester` (entrambi distribuiti da `git`).
  Nuovo test di regressione `tests/unit/test_engine_install_hints.py` vieta ogni
  riferimento mobile o pacchetto errato e àncora adapter **e** catalogo al manifest.

### Added

- **Apollo: export degli alert in Elasticsearch `_bulk` (`BLUE-2`).** Nuovo
  `olympus.apollo.elastic` e opzioni `--elastic-bulk` / `--elastic-index` su
  `apollo test`/`apollo run` che scrivono gli alert come corpo di richiesta
  `_bulk` (riga azione `create` keyata sull'`alert_id` + documento ECS, newline
  finale), file owner-only `0o600`. Ingest idempotente per `alert_id`; formatter
  puro e offline accanto a ECS/OCSF/HEC, la consegna live al cluster resta
  separata e gated. Secondo formatter offline di BLUE-2.
- **Engine: preflight fail-closed condiviso e comando `olympus engines preflight`
  (`TOOLS-4.1`).** Nuovo servizio puro e offline `olympus.engines.preflight` (I/O
  iniettato, nessuna rete né target) che decide se una scansione può partire: richiede
  ogni engine `mandatory` (nmap, nuclei, httpx) più quelli nominati con `--engine`, ed
  esce **8** (`ENGINE_MISSING`) con il comando d'installazione **pinnato** per ogni engine
  assente/sbagliato, **0** se tutto è pronto; gli engine `api`/commerciali non bloccano mai
  (nessun artefatto locale). Pensato come gate operatore/CI prima di lanciare una scansione.
  La decisione è fail-closed per costruzione: un engine assente è deciso senza avviare
  alcun processo (il probe non viene raggiunto). **Primo cablaggio in `themis preview`:** il
  preview ora riporta la prontezza dell'engine richiesto (solo lookup su PATH, nessuna
  esecuzione) in output umano e JSON (`engine_ready`/`engine_install`), e il nuovo flag
  opt-in **`--require-engine`** fa uscire il preview con **8** se l'engine governato non è
  pronto. Il gate ora usa la **readiness completa** scope-ata al singolo scanner (binario,
  tool corretto, versione/commit rispetto al pin **e dipendenze dati pinnate**, es. i
  template di nuclei) via `olympus.engines.preflight.scanner_readiness` — non più solo la
  presenza del binario, così `nuclei` con template al commit sbagliato è correttamente «non
  pronto». Così un'automazione può gatare una scansione sulla prontezza reale. Default
  invariato: un preview normale descrive soltanto (nessun processo avviato). Resta da cablare
  l'invocazione automatica negli altri percorsi (run/API/Web/worker) con la parità
  cross-interfaccia e la verifica in CI/lab.

- **Apollo: export degli alert in Splunk HEC (`BLUE-2`).** Nuovo
  `olympus.apollo.hec` e opzione `--hec` su `apollo test`/`apollo run` che
  scrivono gli alert come envelope Splunk HTTP Event Collector (NDJSON,
  owner-only `0o600`), con il documento ECS riusato come payload `event`.
  Formatter puro e offline accanto a ECS (`--ecs`) e OCSF (`--ocsf`); la consegna
  a un SIEM live resta un passo separato e gated. Primo tassello offline di BLUE-2.

- **Demo: pagina dashboard statica (`DEMO-2`).** Nuova `public/dashboard.html`
  (voce nav "Dashboard") che riproduce la dashboard operativa nella demo Vercel:
  stato sistema con le versioni reali, findings per severità e copertura ATT&CK per
  tattica prodotti dai motori reali (`severity_breakdown`, `tactic_counts`) su dati
  sintetici etichettati; conteggi job illustrativi. Mantiene la demo fedele alla
  Web UI dopo l'incremento WEB-4. Offline, coperta dal drift gate preview.
- **Dashboard WEB-4: card stato sistema e coverage ATT&CK per tattica.** La
  dashboard principale `/` guadagna una card **System status** (versione della
  piattaforma, versione della mappa ATT&CK e stato per-sottosistema
  configurato/non configurato — job store, catalogo/lifecycle/baseline findings,
  engagements, incidenti, rule pack Apollo) e una sezione **Tactic coverage** che
  mostra le tecniche distinte per tattica ATT&CK tramite il nuovo helper offline
  `olympus.vulcan.attack.tactic_counts`. Tutto read-only e derivato dalle sorgenti
  reali già esposte, gated per scope; con questo `WEB-4` è completo.
- **Workbench Argus e Artemis su Web e API (`WEB-3` / `API-2`).** Due slice offline
  che completano la copertura Web per-tool dell'ecosistema. **Argus:** `GET /argus`
  + `POST /api/v1/argus/ct-subdomains` (`olympus.argus-ct-subdomains` `1.0.0`)
  estraggono i sottodomini in-dominio da un export Certificate Transparency
  (crt.sh JSON) con il core condiviso `parse_crtsh_response` — normalizzati,
  deduplicati, ordinati; nessuna query CT inviata. **Artemis:** `GET /artemis` +
  `POST /api/v1/artemis/fingerprint` (`olympus.artemis-fingerprint` `1.0.0`)
  effettuano il fingerprint passivo di una risposta HTTP acquisita (status, header,
  body opzionale) contro le signature tecnologiche con il core condiviso
  `fingerprint_response` — nessuna richiesta inviata. Nuovi scope `argus:read` e
  `artemis:read`; CSRF, rate limit e bound su input sulla Web. Demo statiche
  `public/argus.html` e `public/artemis.html` generate dai motori reali. Con questo
  incremento ogni tool dell'ecosistema ha una pagina Web dedicata.
- **Pianificatore Athena su Web e API (`WEB-3` / `API-2` / `INT-3`).** Nuovo
  workbench `GET /athena` e slice tipizzata `GET /api/v1/athena/profiles`
  (`olympus.athena-profile-list` `1.0.0`) + `POST /api/v1/athena/plan`
  (`olympus.athena-plan` `1.0.0`): si scelgono un profilo di scansione (target-free),
  uno o più target autorizzati, lo scope d'ingaggio e un riferimento di
  autorizzazione confermato, e si ottiene un piano firmabile `olympus.athena.plan`
  con digest del piano e dello scope, pronto per `olympus athena run`. Browser, API
  e CLI (`athena plan from-profile`) usano lo stesso core offline
  `ScanProfile.build_plan`, quindi producono piani identici. Nuovo scope
  `athena:read`; CSRF, rate limit e bound su target/domini. La costruzione è
  deterministica e senza rete: genera un documento, non esegue alcuna scansione, e
  un profilo non si auto-autorizza mai (senza conferma esplicita la richiesta è
  rifiutata con 422). Demo statica `public/athena.html` generata dal motore reale.
- **Verifica della catena di custodia Minerva da Web e API (`WEB-3`/`API-2`/`INT-3`).**
  Nuovo workbench `GET /minerva` + `POST /minerva/verify` e endpoint tipizzato
  `POST /api/v1/minerva/verify-ledger` (contratto `olympus.minerva-ledger-verification`
  `1.0.0`): si incolla un ledger `olympus.custody` e la catena di hash è verificata
  offline dallo stesso motore della CLI. Il core è stato rifattorizzato estraendo
  `inspect_ledger_text(text, …)`, condiviso da CLI/API/Web. Nuovo scope
  `minerva:read`; firma Ed25519 verificata quando il server è avviato con
  `--minerva-custody-public-key <file>` (chiave pubblica, non segreto), altrimenti
  un ledger firmato è riportato come non verificato. Nessun input di chiavi, path o
  evidenze dal client; CSRF, rate limit e audit esistenti mantenuti. Demo statica
  `public/minerva.html` che verifica il ledger d'esempio con il motore reale.
- **Workbench Metis di estrazione CTI su API e Web (`WEB-3` / `API-2`).** Nuovo
  motore condiviso offline `olympus.metis.extraction.extract_from_source` che
  unifica testo libero, bundle STIX 2.1 e eventi MISP in un'unica forma onesta
  (indicatori normalizzati + elementi scartati con motivazione). `POST
  /api/v1/metis/extract` espone il contratto versionato `olympus.metis-extraction`
  `1.0.0`; la pagina Web `/metis` riusa lo stesso motore (scope `metis:read`, CSRF,
  rate limit, input e numero di item limitati). Parsing locale e deterministico,
  nessuna raccolta o chiamata di rete; un set vuoto di indicatori non implica input
  pulito quando ci sono elementi scartati. Demo statica `public/metis.html`
  generata dal motore reale. Doc [`docs/web.md`](docs/web.md); test
  `tests/unit/test_metis_extraction.py`, `tests/unit/test_themis_api.py`,
  `tests/unit/test_themis_web.py`, `tests/unit/test_build_preview.py`.
- `olympus core restore-drill --jobs`: il drill copre anche il database job Themis;
  `ThemisJobStore.backup` non lascia più sidecar `-wal/-shm` orfani (ROADMAP `WEB-J-01`).
- `olympus themis scope backup|verify-backup|restore`: validated, create-only,
  owner-only snapshots of the Themis scope file (ROADMAP `WEB-J-01`).
- **Test browser reale per gli stati dello store Web (`WEB-B-01`).** Chromium via
  Playwright (opzionale, saltato se assente) conferma che store corrotti non
  appaiono come vuoti.
- **Demo interattiva a fixture su Vercel (`WEB-K-c`).** `public/demo.html` e
  `demo-report.html` generati da `scripts/build_preview.py`: job simulato
  recon → scan → enrich → report con output registrati, parser e renderer reali,
  nessuna esecuzione; CSP `script-src 'self'` solo sulla route `/demo`.
- **Wizard New Assessment guidato (`WEB-E`).** La Web UI Themis espone un flusso
  activity-first (`GET /assessments/new`): engagement → target → scope → tipo di
  attività (recon/network/web/vulnerability) → tool o **Automatic** → anteprima
  "Olympus is about to run" (`POST /assessments/preview`, che non accoda nulla e
  ri-valida scope ed engagement) con classe di rischio `PASSIVE`/`ACTIVE`/
  `INTRUSIVE` → autorizzazione → launch (`POST /jobs`) → stato SSE reale. Secret
  Scan/Detection/Full sono dichiarate oneste come gestite da altri moduli con
  hint CLI, mai simulate; Automatic rifiuta se nessun tool è `ready`. Nuova
  classificazione interface-agnostica `olympus.integrations.activity` (attività
  dalla categoria del registry, rischio da mappa revisionata con default sicuro
  `ACTIVE`, riassunti in linguaggio semplice), modalità Advanced e enhancement
  progressivo conforme alla CSP. Doc [`docs/web.md`](docs/web.md); test
  `tests/unit/test_scanner_activity.py` e `tests/unit/test_themis_web.py`.

### Changed
- **Runtime Themis nativo (`SEC-A`, primo punto).** `serve`/`web` avviano la stessa
  Web UI autenticata; `migrate` aggiorna il database job nativo con rifiuto di
  database legacy/estranei e versioni non supportate; `workers` usa SQLite,
  lease e cancellazione SIGINT/SIGTERM senza Redis/Celery/Alembic. Diagnostica
  senza modifiche a `sys.path`, extra `themis` ridotto al web stack nativo.
  Docker/Compose distribuiscono la wheel senza `vendor/`, con utente non-root,
  rootfs read-only e TLS/identità obbligatori. Smoke wheel e container in CI,
  test del lifecycle condiviso e guida IT/EN con backup/rollback.
  Il sorgente VAP resta archiviato per la successiva matrice completa di parità;
  `vap.db` non viene convertito e i vecchi flag Celery/web legacy sono rimossi.
  Corretto un falso positivo documentale del secret scan storico tramite il
  fingerprint esatto del finding; nessuna allowlist generale aggiunta.
- **Variabili d'ambiente THEMIS_* con fallback (`DEV-I`, Milestone 1c).** Le
  variabili di configurazione sono ora canonicamente `THEMIS_*`, con risoluzione
  centralizzata `THEMIS_*` → `AEGIS_*` → `VAP_*` in `olympus.themis.config`
  (resolver bidirezionale; impostare due nomi a valori diversi è rifiutato come
  ambiguo). Aggiornati i call site (sandbox, nuclei, capabilities,
  scanner-doctor, chiave API della CLI), `docker-compose.yml` e la
  documentazione; aggiunto un test del fallback. Le deployment esistenti che
  usano `AEGIS_*` o `VAP_*` continuano a funzionare senza modifiche. Completa
  `DEV-I` (rename AEGIS → Themis).
- **Migrazione schema-name e provenance AEGIS→Themis (`DEV-I`, Milestone 1b).**
  Gli schema name versionati sono ora `olympus.themis-*` e il valore provenance
  `Source` è `"themis"`. Un canonicalizzatore
  (`core.contracts.canonicalize_schema_name`, usato in `migrate_document`, in
  `validate_contract_header` e nel caricamento delle identità) riscrive i
  documenti persistiti sotto i vecchi nomi `olympus.aegis-*`, e il membro
  deprecato `Source.AEGIS = "aegis"` mantiene validi i record storici: nessun
  contratto diventa illeggibile. Schema catalog e golden rigenerati; aggiunti
  test di migrazione e di provenance. Le variabili d'ambiente `AEGIS_*` restano
  invariate (migrazione a `THEMIS_*` con fallback in Milestone 1c).
- **Rinominato il sottosistema AEGIS in Themis (`DEV-I`, Milestone 1).** Il
  control plane degli scanner specialistici ora vive in `src/olympus/themis/`,
  con comando `olympus themis` e API `olympus.themis.api`; classi, funzioni, tag
  FastAPI, doc (`docs/themis-*.md`), servizi docker (`themis-*`) e file di test
  sono stati migrati. `olympus aegis` resta un **alias deprecato** che emette un
  warning e inoltra a `olympus themis` (una sola implementazione), verificato da
  un CLI backward-compatibility test. Per non invalidare i dati persistiti, gli
  **schema name** versionati (`olympus.aegis-*`), il valore provenance `Source`
  `"aegis"` e le **variabili d'ambiente** `AEGIS_*` restano invariati in questa
  milestone e migreranno in M1b con migrazione e fallback dedicati (vedi
  `ROADMAP.md` `DEV-I`). Nessun contratto dati rotto; Ruff/Mypy/Pytest/schema
  catalog/golden verdi.

### Fixed
- **Test deadline/timeout del coordinator Athena reso deterministico
  (`fix(verify)`).** Il runner di test `_Runner(block=True)` dormiva per un tempo
  fisso (1.2s) che correva contro la finestra di attesa del coordinator (~1.0s):
  con un margine di 0.2s, una macchina sotto carico poteva far terminare il
  worker *prima* che `wait()` scadesse, così il job veniva classificato come
  `SUCCEEDED`/`TIMED_OUT` per completamento invece di esercitare il percorso di
  cancellazione per deadline sotto test (flakiness osservata in
  `test_deadline_limits_running_batch`). Ora il runner finto rispetta il token di
  cancellazione cooperativa (con un tetto di sicurezza), eliminando la race e
  modellando un adapter ben educato. Nessuna modifica al codice di produzione: il
  coordinator resta corretto. Test: `tests/unit/test_athena_engine.py`.

### Security
- **Hash Gravatar MD5 marcato `usedforsecurity=False` in `argus.email_osint`
  (`fix(verify)`).** L'MD5 serve solo a ricostruire l'URL pubblico dell'avatar
  Gravatar, non come primitiva di sicurezza. Dichiararlo esplicitamente comunica
  l'intento al backend `hashlib` e agli analizzatori statici, azzerando l'unico
  finding Bandit di severità *High* (B324) sull'albero sorgente senza alterare il
  digest prodotto. Test invariati: `tests/unit/test_argus_email.py`.

### Added
- **Web control plane nativo (`WEB-A`).** Nuova interfaccia browser
  `olympus.themis.web` (FastAPI + Jinja2 + server-sent events) servita da
  `olympus themis web`, costruita **sopra** l'API Themis esistente senza
  duplicare logica di sicurezza: un job avviato dal browser passa per lo stesso
  `ThemisJobStore`, la stessa risoluzione dello scope registrato, la stessa
  execution policy, sandbox, rate limit, retention e audit trail redatto della
  CLI — indistinguibile per policy e audit. Nessun `POST /run-command` né shell
  arbitraria: solo richieste tipizzate (`scanner`/`target`/`scope`) validate con
  lo stesso contratto `JobSubmission`. Hardening P0: sessione via cookie firmato
  `HttpOnly`/`Secure`/`SameSite=Strict` emesso solo da una credenziale valida;
  token CSRF sincronizzatore su ogni form che cambia stato; Content-Security-
  Policy restrittiva senza script/stile inline più header di sicurezza e body
  limitato; scope enforcement per rotta; streaming SSE degli stati del job con
  pulsante **Cancel** collegato alla cancellazione reale. Testo influenzato dal
  target ripulito da sequenze di controllo del terminale e segreti URL, con
  autoescaping HTML (`SEC-H`). `jinja2`/`python-multipart` spostati nell'extra
  `api`. Aggiunti test di web-security e job-lifecycle e `docs/web.md`;
  threat model aggiornato.
- **Workflow di suppression dei finding (`WEB-C`).** `core/finding_lifecycle`
  espone `suppress`/`unsuppress`/`is_suppressed`: sopprimere un finding
  (accepted-risk o false-positive) **esige una motivazione non vuota** e uno stato
  di suppression, passa comunque per la macchina a stati e produce il record
  d'audit; `unsuppress` riapre un finding soppresso a `confirmed`. Completa il
  ciclo di vita dei finding di `WEB-C`. Aggiunti test e documentazione
  (`docs/findings.md`).
- **Wiring engagement_id in Athena/Themis (`WEB-B`, completa slice 2).** Il
  coordinator Athena marca gli oggetti prodotti (asset + finding, path Themis
  incluso) con l'`engagement_id` del piano **solo quando è un id canonico**
  (`ENG-YYYY-NNNNN`, nuovo helper `core.models.is_canonical_engagement_id`); le
  etichette libere dei piani (`ENG-DEMO-2026`, `ENG-1`) non vengono marcate, così
  nessuna fixture/golden si rompe. I due namespace restano distinti per disegno:
  l'id di piano Athena è un'etichetta locale, l'`engagement_id` core referenzia un
  record `olympus.engagement`. Aggiunti test del coordinator e dell'helper.
- **Audit trail del ciclo di vita dei finding (`WEB-C`).** Nuovo contratto
  versionato `olympus.finding-transition` (`FindingTransition`: `from_status`,
  versionato `olympus.finding-transition` (`FindingTransition`: `from_status`,
  `to_status`, `actor` single-line, `reason` opzionale, `occurred_at`, scoped
  all'`engagement_id`), `core/finding_lifecycle.record_transition` che applica una
  transizione legale e ne restituisce insieme il record immutabile, e lo store
  SQLite **append-only** owner-only `findings/store.SqliteFindingTransitionStore`
  (`append`/`history`, rifiuta id duplicati, valida l'header on load). Risponde a
  "chi ha accettato questo rischio e quando?" senza fidarsi del finding mutabile.
  Nuovo prefisso id `FTR`. Schema catalog e golden rigenerati; aggiunti test e
  documentazione (`docs/findings.md`).
- **Tagging, ricerca e filtri sui finding (`WEB-C`).** Nuovo campo
  `Finding.tags` (additivo e retro-compatibile — schema resta `1.0.0` — con
  normalizzazione: trim, scarto dei vuoti, de-duplica preservando l'ordine) e
  nuovo modulo `vulcan/search.py` con `FindingFilter` (value object immutabile:
  stato, source, severità minima, `engagement_id`, KEV, has-CVE, tag
  case-insensitive "tutti", testo libero su titolo/descrizione/reference/CVE/CWE/
  tag/id, risk score minimo) e `search_findings`. I criteri si combinano in AND,
  i criteri non impostati non vincolano, e l'ordine d'ingresso è preservato
  (il ranking resta separato). Fonte unica dei predicati per CLI/TUI/Web. Schema
  catalog e golden rigenerati; aggiunti test e documentazione
  (`docs/findings.md`).
- **Deduplica cross-scanner lossless dei finding (`WEB-C`).**
  `vulcan/aggregate.merge_duplicate_findings` fonde i finding che descrivono la
  stessa vulnerabilità sullo stesso asset (identità: stesso `asset_id` + stesso
  set di CVE, o titolo normalizzato quando non ci sono CVE) in un unico finding
  **senza perdere evidenza**: evidence, reference, CVE e CWE vengono unite e per
  ogni scalare vince il segnale più urgente (max severity/CVSS/EPSS, KEV se visto
  da una qualsiasi fonte, confidence più alta); il rappresentante (severità più
  alta, poi risk, poi id stabile) fornisce titolo/descrizione/remediation/stato/
  id, e i timestamp si allargano allo span reale del gruppo. Integrata nel
  pipeline di aggregazione Vulcan dopo il dedup per ID; stabile e idempotente.
  Aggiunti test e documentazione (`docs/findings.md`).
- **Macchina a stati del ciclo di vita dei finding (`WEB-C`).** Nuovo modulo
  `core/finding_lifecycle.py` che definisce le transizioni legali tra i 7 stati
  `FindingStatus` (triage, confirmed, false-positive, accepted-risk,
  in-remediation, closed, con riapertura su recurrence/retest). Espone
  `can_transition`/`allowed_transitions` e `transition(finding, target)`, che
  ritorna una **copia** aggiornata (con `last_seen` rinfrescato) e rifiuta mosse
  illegali o no-op con `FindingTransitionError`. È la fonte unica del workflow
  per CLI/TUI/API/Web; nessun cambio di contratto (usa l'enum esistente).
  Aggiunti test e documentazione (`docs/findings.md`). Resta da fare: persistenza
  dell'audit trail delle transizioni e deduplica cross-scanner.
- **Risk score contestuale sui finding (`WEB-C`).** Nuovo metodo calcolato
  `Finding.risk_score()` che restituisce un punteggio `[0, 100]` combinando
  severity, CVSS, EPSS, KEV e confidence nell'ordine di priorità di
  `vulcan/enrichment.prioritize` (KEV domina, poi EPSS alza il floor a
  `epss×100`, poi CVSS/severità come base, confidence come modificatore lieve).
  È calcolato on-demand dai campi correnti — mai stale e senza aggiunte al
  contratto wire/storage — ed è mostrato nei metadati di ogni finding nel report
  PDF (`Risk NN/100`). Aggiunti test e documentazione (`docs/findings.md`).
- **Primitive di associazione all'engagement (`WEB-B`, slice 2).** Il modello
  `Engagement` espone `stamp()`/`stamp_all()` (ritornano una **copia** degli
  oggetti scoped collegata all'engagement, senza mutare l'originale e
  preservandone il tipo) e `covers()` (scope-check che inoltra a
  `EngagementScope.covers`); `SqliteEngagementStore.require()` risolve un
  `engagement_id` o solleva `EngagementStoreError`, così un id sconosciuto
  fallisce all'origine invece di lasciare riferimenti pendenti. Aggiunti test e
  documentazione (`docs/engagements.md`). Resta da fare: far **chiamare** queste
  primitive da Athena/Themis al momento della produzione.
- **Collegamento degli oggetti all'engagement (`WEB-B`, slice 2 — fondamenta
  dati).** I contratti scoped (`Asset`, `Finding`, `Event`, `Evidence`, `Alert`,
  `Incident`, `Observation`) acquisiscono un campo opzionale `engagement_id` via
  la base condivisa `EngagementScopedModel`, che tiene insieme gli oggetti del
  medesimo engagement su CLI/TUI/API/Web. Il campo è additivo e
  retro-compatibile (schema resta `1.0.0`, gli oggetti pre-`WEB-B` validano con
  `engagement_id=None`); quando valorizzato è normalizzato e validato come
  `ENG-YYYY-NNNNN`. Aggiunti test, nota in `docs/engagements.md`; schema catalog
  e golden rigenerati.
- **Finding con intelligence strutturata (`WEB-C`, fondamenta).** Il contratto
  `olympus.finding` acquisisce campi opzionali tipizzati — `cve`, `cwe`, `epss`,
  `epss_percentile`, `kev` e `confidence` (nuovo enum `Confidence`) — con
  validazione (pattern CVE/CWE, probabilità EPSS in `[0,1]`). I campi sono
  additivi e retro-compatibili: lo schema resta `1.0.0` e i finding persistiti
  prima di `WEB-C` validano ancora (i campi default a vuoto). Gli helper
  `Finding.cves()`/`cwes()` preferiscono il campo strutturato e ricadono sul
  free-text estratto via regex. `vulcan/enrichment.extract_cves` usa i campi
  strutturati, e il report PDF (`vulcan/pdf.py`) mostra EPSS/KEV/confidence
  nella tabella CVE e nei metadati dei finding **anche senza** overlay di
  enrichment live (engagement offline/air-gapped). Aggiunti test (unit) e
  `docs/findings.md`; schema catalog e golden rigenerati.
- **Engagement come entità di primo livello (`WEB-B`, slice 1).** Nuovo
  contratto condiviso versionato `olympus.engagement` (`Engagement` +
  `EngagementScope` con perimetro incluso/escluso e `covers()`), store SQLite
  owner-only e comandi `olympus engagement create|list|show`. Un solo modello e
  un solo database per CLI/TUI/API/Web. Aggiunti schema catalog, golden, test
  (unit + integration) e `docs/engagements.md`. Le slice successive collegano
  asset/job/finding all'`engagement_id` ed espongono gli engagement via API/Web.
- **Report PDF formattato (`OPS-SCAN`)** — Vulcan rende un report PDF minimal e
  presentabile: copertina brandizzata, summary (overall risk, conteggi per
  severità con barra di distribuzione, totali), una **tabella delle vulnerabilità
  note** e i finding come blocchi tipografici puliti, più inventario asset/alert,
  dallo stesso modello canonico degli altri formati.
  - **Riferimenti NIST/CVE/CVSS/EPSS** — la tabella elenca una riga per CVE
    (`CVE · CVSS · EPSS · percentile · KEV`) con link cliccabili al NIST NVD; nei
    finding i CVE risolvono al NVD e i CWE a MITRE CWE. EPSS e KEV provengono
    dall'overlay di enrichment, mai inventati: in `olympus vulcan report --pdf`
    via `--kev/--epss`, e in `athena run --report` automaticamente quando la run è
    arricchita. `FindingEnrichment` ora conserva anche l'EPSS per singolo CVE
    (`per_cve`).
  - I colori di severità sono una scala ordinale validata e ogni chip sceglie il
    colore del testo per contrasto, così il significato non è mai affidato al solo
    colore. Ogni valore proveniente dal target è XML-escapato prima di entrare nel
    documento (`SEC-H`).
  - Motore ReportLab (Python puro, offline, nessun binario di sistema) nell'extra
    opzionale `report`; senza l'extra il PDF restituisce un errore chiaro e gli
    altri formati restano invariati. Primo passo del nuovo intervento `OPS-SCAN`,
    che allinea l'esperienza a una suite tipo pentest-tools.com.
- **Resilience fault injection (`DEV-E`)** — integration tests now exercise a
  worker crash and restart, concurrent idempotent submissions, real SQLite writer
  contention, interrupted schema migration rollback and cancellation of an
  already-running external process. AEGIS schema DDL and its version bump now
  commit atomically without blocking ordinary WAL readers.
- **Osservabilità sicura (`DEV-E`)** — metriche con label limitate e prive di
  target, identità, errori e ID; backend opzionali Prometheus e OTLP/HTTP,
  `/metrics` AEGIS autenticato, textfile atomico per processi brevi e trace che
  correlano assessment, job, evidence e report tramite soli ID Olympus validati.
- **Streaming e backpressure (`DEV-E`)** — Apollo normalizza i log e valuta gli
  eventi NDJSON in modo incrementale. Lettura e scrittura applicano limiti
  globali/per-riga, rollback atomico e diagnostica degli scarti limitata; la
  deduplicazione conserva fingerprint compatte invece dell'intero input.
- **Performance baseline (`DEV-E`)** — harness deterministico offline per ingest
  Apollo, deduplicazione Vulcan, rendering dei report e lifecycle della coda
  SQLite AEGIS; misura latenza, CPU e memoria Python, con profili quick/standard
  e budget espliciti attivabili senza vincolare la CI a runner rumorosi.
- **Contratto degli esiti (`DEV-D`)** — gli stati terminali `clean`, `findings`,
  `partial`, `failed` e `cancelled` e gli exit code 0–7 sono ora centralizzati
  nel core. Athena, AEGIS, Apollo e Hermes applicano lo stesso mapping; gli exit
  code legacy/esterni sconosciuti diventano `failed` e un contract test AST
  impedisce ai moduli CLI di reintrodurre numeri locali.
- **Explicit persisted-contract migrations** — a central fail-closed registry and
  versioned CLI manifest migrate legacy AEGIS scopes/jobs, Athena plans, evidence
  references and Metis cases without inventing missing provenance (`DEV-D`).
- **Golden interface contracts** — blocking deterministic fixtures now protect
  CLI JSON/NDJSON, AEGIS OpenAPI, Athena SQLite, and Vulcan JSON/Markdown reports;
  the compatibility policy defines explicit deprecation and support windows
  (`DEV-D`).
- **Versioned contract catalog** — deterministic Draft 2020-12 JSON Schemas are
  published by contract SemVer with stable identifiers, SHA-256 manifest entries,
  a compatibility bundle and a blocking drift check (`DEV-D`).
- **Security-boundary mutation tests** — CI tests mutations in scope validation,
  secret redaction, Nmap parsing, exit-code mapping and Athena job transitions.
- **Test engineering** — unit, contract and offline integration suites now run
  independently in CI. Container and authorized live-lab test collections are
  explicit opt-in and currently contain no cases (`DEV-C`).
- **Quality gates** — Mypy strict sul codice first-party e
  `ruff format --check` sono ora controlli CI bloccanti; il codice è stato
  normalizzato e le incompatibilità di tipo emerse sono state corrette. Pytest
  copre Python 3.11–3.14 su Ubuntu; build della wheel e smoke test CLI verificano
  inoltre le superfici portabili su macOS e Windows. I test real-kernel della
  sandbox sono ora isolati in una suite POSIX con marker strict e job Ubuntu
  dedicato; una soglia del 75% di branch coverage first-party è bloccante in CI
  (`DEV-C`).
- **Governance** — manifest versionato delle label GitHub (`area:*`, `P0`–`P3`,
  `roadmap`, `bug`) e workflow a privilegi minimi che crea o aggiorna soltanto le
  label gestite, senza cancellare quelle esterne al manifest (`DEV-H`).
- **Athena** — AEGIS **scan stage** in the assessment pipeline: `aegis` is now a
  plan adapter, so a single `athena run` chains recon → scan → enrich → report.
  It delegates to a real AEGIS scanner, double scope-gated (Athena guard + AEGIS
  `ensure_allowed`); with `AEGIS_ENABLE_LIVE_SCANS` off it uses AEGIS's own
  scope-gated simulation mode (labelled findings, no binary run), and runs the
  real tool when live scanning is enabled. Scanner is nmap for now.
- **Athena** — offline KEV/EPSS enrichment stage in the assessment pipeline
  (`athena run --enrich-kev/--enrich-epss`): overlays CISA KEV and FIRST EPSS
  from **local** feed files (no network), re-orders the report by real-world
  risk (KEV → EPSS → CVSS → severity), and writes a `<assessment_id>.enriched.json`
  overlay sidecar. Reuses `olympus.vulcan.enrichment`; scope/audit unchanged.
- **Minerva** — HMAC-SHA256 signed custody ledger (schema 2.1.0,
  `OLYMPUS_CUSTODY_HMAC_KEY`) detecting truncation and full rewrite; consistent
  `backup`/`verify-backup`/`restore` of the SQLite case store via the online
  backup API.
- **AEGIS** — native **wapiti** adapter (web vulnerability scanner), taking the
  catalogue to 15/24 native engines. Parses wapiti's JSON report into findings;
  validated `offline-tested` against a REAL captured report from a bounded scan
  of the bundled `labs/mars` target (a genuine reflected-XSS finding).
- **Metis** — IOC sweep (`case sweep`): match a local artifact against a case's
  known indicators using the same normalization as ingest (type+value, never
  substring); reports each hit's source/confidence and exits 1 on any match, 0
  when clean — a scriptable DFIR triage gate.
- **Minerva** — signed timeline export (`timeline --export [--sign-key]`): the
  verified custody timeline is written as a deterministic
  `olympus.minerva-timeline` JSON artifact and, optionally, an Ed25519 signature
  envelope over its exact bytes (reuses `core.signing`), so a third party can
  confirm provenance and detect tampering via `olympus core verify`.
- **Metis** — STIX 2.1 and MISP export/import of indicators (deterministic,
  faithful-subset with explicit skips); backup/restore of the case store;
  authenticated encryption of a case document at rest (`export-encrypted` /
  `decrypt`, `OLYMPUS_METIS_KEY`); optional encrypted whole-store backups
  (`backup --encrypt`, auto-detected and decrypted by `restore`).
- **Core** — `core.crypto`: authenticated symmetric encryption (Fernet + scrypt)
  over the vetted `cryptography` library; `core.signing`: Ed25519 detached
  signatures with pinned-public-key verification (`core keygen`/`sign`/`verify`)
  for third-party verifiable provenance on any artifact (ledger, evidence, SBOM,
  report).
- **Vulcan** — `enrich` overlay adding CISA KEV and FIRST EPSS to findings and
  ranking them by real-world risk (KEV → EPSS → CVSS → severity).
- **Hermes** — shape-based allowlist (path globs / value regexes) and a
  `pre-commit` hook command with a `.pre-commit-hooks.yaml` declaration,
  completing baseline + allowlist + entropy + SARIF + pre-commit/CI.
- **Argus** — investigation-graph correlation (`argus correlate`): connected
  components, degree-ranked pivots, n-hop neighbors, and shared-value
  correlation, plus a JSON round-trip loader for the graph.
- **Apollo** — ECS and OCSF (Detection Finding) NDJSON export for SIEM ingestion,
  a MITRE ATT&CK Navigator layer export, and dependency-free import of the
  faithful subset of Sigma rules.
- **Apollo** — telemetry **ingest** (`apollo ingest --format access-log`): bounded,
  skip-never-guess normalization of real HTTP access logs (Apache/nginx Common &
  Combined, and the Python `http.server` variant) into `core.Event` NDJSON that
  `apollo run` consumes end to end. First front door for operational telemetry;
  additional formats (Sysmon, Zeek) can plug into the same shape.
- **Core** — evidence digests computed from real artifact bytes at capture
  (`core.evidence`, `minerva capture`); pre-write target validation and race-free
  create-only atomic writes (`core.fileio.ensure_write_target`).
- **Supply chain** — CycloneDX SBOM (`core sbom`), hash-pinned constraints
  (`core lock`), a blocking pip-audit CI job, and digest-pinned container images.
- **Governance** — CODEOWNERS on security-critical paths and a grounded threat
  model (`docs/threat-model.md`).

### Fixed
- **Flake d'ordine nel test TUI.** `test_tui.py::test_command_screen_executes_real_cli_without_shell`
  attendeva solo ~2s il completamento di un subprocess reale
  (`python -m olympus.cli ...`); sotto carico della suite completa l'avvio a
  freddo dell'interprete supera i 2s e l'assert falliva. Budget d'attesa reso
  generoso (fino a ~30s, polling invariato): l'assert riflette l'esito reale del
  comando, non la latenza di scheduling. Nessuna modifica al prodotto.

### Testing
- Test offline della validazione del manifest e del piano non distruttivo di
  sincronizzazione delle label GitHub.
- Property-based (fuzz) tests over the SSRF address guard and the audit/evidence
  redaction (`tests/unit/test_property_security.py`, Hypothesis): the guard never
  accepts a non-global destination — including one wrapped in IPv6 — and no
  secret survives redaction at any nesting depth. `hypothesis` added as a dev
  dependency.
- Adapter parsers validated against REAL captured tool output rather than
  invented fixtures: `whatweb`, `wafw00f`, `nmap` and `testssl` run against a
  local authorized target (HTTP and a self-signed HTTPS endpoint), output saved
  verbatim under `tests/fixtures/aegis/live/` and consumed by
  `tests/unit/test_aegis_adapters_live_capture.py`.

### Changed
- All Argus persistence writes routed through atomic, owner-only, no-symlink
  writes (`core.fileio.atomic_write_text`).
- `docker-compose.yml` core services hardened with `no-new-privileges`,
  `cap_drop: [ALL]` and resource limits; the ZAP engine requires an API key
  (`AEGIS_ZAP_API_KEY`) instead of disabling it; a dedicated `backend` network.

### Security
- Closed the custody-ledger truncation/rewrite gap via HMAC signing.
- Removed the unauthenticated ZAP API default.
- Bounded the scrypt KDF parameters read from an encryption envelope, so a
  hostile document cannot turn decryption into a memory-exhaustion bomb
  (self-review finding).
- Pinned HTTP clients no longer inherit an environment proxy for any scheme, so
  a plain-HTTP request cannot be silently unpinned via an HTTP_PROXY (the HTTPS
  CONNECT tunnel was already refused).
- Import parsers (Sigma, MISP) refuse a non-scalar value instead of
  stringifying it into a bogus rule/indicator.
- Audit/metadata redaction now reaches URL query secrets nested inside list
  values (and nested lists), not only a URL that is the immediate value of a
  key (self-review finding).
- Scanner-output evidence redaction now removes the credential *after* an
  `Authorization`/`Proxy-Authorization` scheme word (`Bearer <token>`,
  `Basic <b64>`), instead of redacting only the scheme name and leaking the
  token (self-review finding).

_Runtime-dependent items (live scanner runs, container runtime behaviour, remote
feeds) are tracked with their blockers in `ROADMAP.md` (prerequisites D1–D12)._
