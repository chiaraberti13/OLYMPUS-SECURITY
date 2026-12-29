# Optional AI layer

Olympus has an **optional** AI layer (ADR-011, ADR-012). It is **off by default**:
with the feature flag unset the platform behaves exactly as without it. Nothing in
the AI layer runs a scanner, and every action that would touch a target or run an
engine still goes through Themis authorization, scope and isolation — the AI layer
schedules and reasons, Themis remains the only execution authority.

Enable it with:

```bash
export OLYMPUS_AI_ENABLED=true
```

## Model Router (`olympus.ai.router`, AI-2)

The router is the one place the AI layer talks to a language model, under the
contract decided in ADR-012 (`DEC-13`):

- **Local by default.** A local provider is used first. The bundled
  `DeterministicLocalProvider` always works offline with no model weights, so there
  is always a deterministic local path. A real local runtime (llama.cpp /
  Ollama-class) plugs in through the `ModelProvider` port.
- **No egress without opt-in, redacted when it happens.** An external provider is
  used only when the caller asks for it **and** the router was built with
  `allow_external=True` (the registered per-engagement opt-in). Even then the prompt
  is redacted first (`redact`: IPv4 and IPv6 addresses, emails and the
  engagement's target terms are masked, per the DATA-3 privacy policy). Without
  the opt-in the external provider is never called — no data leaves the perimeter.
- **Bounded.** Every call is counted against a `Budget` (tokens and calls);
  exceeding it fails closed (`BudgetExceededError`).
- **Deterministic when off/unavailable.** A disabled layer or no usable provider
  raises `RouterDisabledError`; the router never falls back to an external model
  silently.

The router performs no network I/O itself: providers are an injectable port, so the
whole module is unit-tested offline (`tests/unit/test_ai_router.py`). Egress happens
only inside an external provider adapter behind that port.

```python
from olympus.ai.router import default_router

router = default_router()  # OLYMPUS_AI_ENABLED must be set, else it refuses
answer = router.generate("summarise these findings", max_tokens=256)
```

## Orchestration core (`olympus.ai.orchestrator`, AI-1)

The orchestrator schedules a task graph of agent actions — it is **not** an execution
engine. Every action that would touch a target or run an engine is delegated to an
injected **execution authority** port (Themis in production); the orchestrator never
executes directly, so Themis stays the only authority for scope, isolation and
authorization. Each action carries an `ActionClass`, and the DEC-14 gating matrix
decides how it runs:

| Action class | Gate |
| --- | --- |
| observe / analyze | autonomous |
| active (live scan/engine) | requires the authority's in-scope authorization |
| destructive (exploitation, external writes, remediation apply) | requires explicit human approval **and** the authority |

It is fail-closed: a denied action is refused and its dependents skipped, every step
is recorded with provenance in the trail, and with the flag off it is inert. The
authority and approvals are injectable ports, so it is unit-tested offline
(`tests/unit/test_ai_orchestrator.py`).

**Budget control.** A run may carry a `Budget` (`max_calls`, `max_tokens`). The
budget is consulted *before* a step is delegated to the authority, so an
over-budget step is refused (never executed) and its dependents are skipped like
any other refusal — fail-closed, deterministic, no partial side effect.

**Checkpoint recovery.** A run produces an `OrchestratorCheckpoint` (a
deterministic snapshot: completed / refused / skipped / failed steps, spend and
the trail; `to_dict`/`from_dict` round-trip). `resume(actions, checkpoint)`
continues a run: only the steps that previously **completed** are trusted and are
*not* re-executed; every other step — refused, skipped, failed or never reached —
is attempted again and **re-gated**. Recovery therefore never replays an already
authorized action and never skips a fresh authorization check, so a resumed run
cannot become a way around the authority. A step whose execution raises is
recorded as `failed` (not `ran`) and retried on resume.

## Fact Graph (`olympus.ai.fact_graph`, AI-3)

The AI layer's verifiable memory. A `FactGraph` is a graph in which **every node
and edge is an assertion** carrying its own `Provenance`: who asserted it, a
`Confidence`, an `EpistemicClass` (the shared `EXPL-1`/`CORR-1` taxonomy) and any
backing custody evidence (an `EVD-YYYY-NNNNN` id or a SHA-256 digest; free-text
scanner diagnostics are dropped, never shown as evidence). It is a pure, offline
substrate that **reuses** the existing graphs rather than reimplementing them —
`from_investigation` maps an Argus `Investigation`, `from_correlations` maps
Vulcan `Correlation`s, carrying each correlation's own grade through unchanged.

Its load-bearing invariant is **non-promotion: a hypothesis is never presented as
a fact**, and it is structural, not a convention. The only way to combine two
assertions about the same node or edge (`add_node`, `add_edge`, `merge`) keeps the
**weaker** epistemic class and the **lower** confidence of the two; there is no API
that raises an assertion's standing, so a `suggested_correlation` lead or an
`unverified_hypothesis` can never be upgraded to `observed_evidence` by a later,
stronger-looking claim. `facts()` returns only the observed/deterministic tier so
a caller can show facts without ever leaking a lead into them. The graph is
inspectable and reproducible at parity of input (deterministic `to_dict` with a
round-tripping `from_dict`) and makes no network call. Tested offline in
`tests/unit/test_ai_fact_graph.py`.

## Evaluation harness (`olympus.ai.eval_harness`, AI-7)

A reproducible quality gate for the AI workflows (ADR-012 / `DEC-16`). It is
**deterministic and offline** and **reuses the existing evaluation path** —
`athena.purple.evaluate_detection_exercise`, which scores detection over Apollo
telemetry — rather than introducing a new scoring engine. Each case in a
**committed corpus** (`tests/fixtures/ai/eval/corpus.json`) is scored into honest
metrics: detection coverage, gap count, false-positive rate and **reproducibility**
(the same evaluation is run twice and must agree). "Improvement" is a **measured
delta** against a committed baseline (`baseline.json`), never an opaque learned
score; a run that cannot be reproduced to the same result is a regression, not an
improvement. `run_eval_suite` reports, deterministically, which cases improved,
regressed or are new, and `regressed` is the gate's fail condition. The harness is
**additive** — it weakens no existing gate — and its results are traceable and
comparable across versions (a committed baseline that a drift test keeps honest).
Tested offline in `tests/unit/test_ai_eval_harness.py`.

## Status

`AI-0` (audit + license matrix) and the foundational decisions `DEC-13`/`DEC-14`/
`DEC-16` are recorded (ADR-011, ADR-012). The Model Router (`AI-2`) and the
orchestration core with its gating/authority-delegation invariants (`AI-1`) are
implemented and tested, and the verifiable Fact Graph (`AI-3`) is implemented as
a pure offline substrate with its non-promotion invariant tested, and the
evaluation harness (`AI-7`) is implemented as a deterministic, offline gate that
reuses the Purple evaluation path and diffs a committed corpus against a committed
baseline. The orchestration core now also has deterministic **budget control**
and **checkpoint recovery** (`resume` re-gates every unfinished step). Still to
come, each behind the flag with its own fail-closed tests: a real local-LLM
runtime adapter; the remaining orchestration components
(Planner/Coordinator/Verifier/Memory) wired to the live Themis authority
(`API-3`); and the specialized agents (`AI-4`).
