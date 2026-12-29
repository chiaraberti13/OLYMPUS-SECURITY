# Clean-checkout install verification (REL-1)

**Date:** 2026-12-29
**Scope:** REL-1 acceptance criterion *"installazione da copia pulita"* (install
from a clean checkout). The upgrade/rollback proof and the actual PyPI release
remain owner-gated (CICD-3 Trusted Publisher).

## Method

A clean checkout was produced with `git archive` from the published tree (no
`.git`, no local build artifacts), installed into a fresh virtual environment,
and exercised from a working directory **outside** the source tree so the
installed package — not `src/` — is what runs.

```bash
git archive --format=tar HEAD | tar -x -C /tmp/cleanco
python3 -m venv /tmp/cleanvenv
/tmp/cleanvenv/bin/python -m pip install /tmp/cleanco     # RC=0
cd /tmp && /tmp/cleanvenv/bin/olympus --version           # 0.2.0
```

## Results

| Check | Outcome |
|---|---|
| `pip install .` from the exported tree | success (exit 0) |
| `olympus --version` | `0.2.0` |
| `olympus --help` module wiring | all modules listed (argus, helios, artemis, hermes, apollo, minerva, athena, themis, vulcan, proteus, metis) |
| `olympus argus devices --help` (OSINT-7) | renders; CLI path is live-only by design (`--api-key`), offline analysis is Web-only |
| `import olympus, olympus.argus.devices, olympus.hermes.exposure` | resolves from `site-packages`, not `src/` |
| `olympus themis maturity` (default) | renders the ledger block (6 catalog-only / 3 adapter-ready / 15 live-tested) |
| `olympus themis matrix` (default) | renders the 24-scanner matrix |

## Defect found and fixed

On the first clean-install run, `olympus themis maturity` (default mode) exited
with a raw filesystem error naming an internal `site-packages/.../docs/` path.
The command computes its output entirely from the maturity ledger
(`render_status_section()`), but it also read the committed
`docs/scanner-maturity.md` **unconditionally** — a file only present in a
repository checkout — before branching on `--check` / `--write`. The sibling
`olympus themis matrix` was already correct (it reads the doc only under
`--check`).

The doc read now happens only for `--check` / `--write` (the repo/CI
drift-check and rewrite paths); default mode renders from the ledger alone and
works on a plain installed package. Regression test:
`tests/unit/test_scanner_maturity.py::test_maturity_default_mode_does_not_need_the_committed_doc`.

## Still owner-gated (not a code defect)

- Upgrade / rollback proof across published versions (needs a prior release).
- The PyPI release itself (CICD-3 Trusted Publisher, configured by the owner).
