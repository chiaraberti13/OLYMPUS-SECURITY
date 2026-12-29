# `.claude/` — autonomous development configuration

Tooling that supports the repository's autonomous, iterative, self-correcting
development loop (see `AGENTS.md`). Governance notes are in Italian per project
convention; code, commits and the scripts themselves are in English.

## Specialized subagents — `.claude/agents/`

Concrete subagents that realize the "activation selettiva" principle of
`docs/COMPETENZE.md` (only the relevant perspective intervenes, and whoever
implements is not the sole validator). Spawn them with the Agent tool by name.

| Agent | Role | When |
|---|---|---|
| `independent-reviewer` | Correctness + security critical review (read-only) | After implementing security-sensitive or non-trivial code, as an independent validator. Reports only verified, impactful defects. |
| `qa-validator` | Deterministic QA with real evidence (read-only) | To verify a tranche before publishing: runs the gate and targeted tests, reports exit codes. |
| `roadmap-strategist` | Critical-path task selection (read-only) | At the start of a tranche, to pick the next executable task from `docs/ROADMAP.md`. |

A newly added agent file is picked up at the next session start, not mid-session.

## Quality-gate scripts — `scripts/`

- **`scripts/dev_gate.sh [pytest target ...]`** — the fast per-tranche gate run
  before every push to `main`: `ruff check`, `ruff format --check`,
  `mypy --strict src/olympus`, i18n parity, docs-site drift, a secret scan, and
  (if targets are given) `pytest` with the one known environment-only failure
  deselected. Deterministic and offline; this is *not* the final gate.
- **`make check`** — the full gate (adds the branch-coverage ≥75% and mutation
  suites); CI enforces it. Run before a release, not on every tranche.
- **`scripts/session_resume.sh`** — read-only; prints the resume point (branch,
  last `main` commit, open P0/P1 roadmap items). Safe to run manually at any
  time. The single planning source stays `docs/ROADMAP.md` (no parallel state
  file, per `AGENTS.md`).

## SessionStart hook (not configured here)

A `.claude/settings.json` `SessionStart` hook running `scripts/session_resume.sh`
would surface the resume point automatically on every session. It was **not**
committed: Claude Code "auto mode" blocks writing an auto-executing hook
(oversight), so the owner must add it themselves if they want it automatic. Run
the script manually meanwhile.

## Notes on unsupported requests

`TaskCompleted` and `TeammateIdle` are not Claude Code hook events and were not
invented; the supported events are `SessionStart`, `Stop`, `SubagentStop`,
`PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `PreCompact`, `SessionEnd`,
`Notification`. No blocking `Stop`/`SubagentStop` gate is configured on purpose:
it would risk unproductive loops (which `AGENTS.md` warns against) and trap
future sessions. Enforcement is explicit — run `scripts/dev_gate.sh` in the loop.
