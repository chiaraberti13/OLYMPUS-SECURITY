#!/usr/bin/env bash
# Deterministic per-tranche development gate for the autonomous loop.
#
# This is the fast, offline gate run on every tranche before publishing to
# `main` (see AGENTS.md "Sviluppo intensivo e pubblicazione"). It is NOT the
# final release gate — that is `make check` (adds the full coverage and
# mutation suites) and CI. Keep this fast so the loop stays productive.
#
# Usage:
#   scripts/dev_gate.sh [pytest-target ...]
#
# With no arguments it runs the static gates and a secret scan only. Any
# arguments are passed to pytest as targets, e.g.:
#   scripts/dev_gate.sh tests/unit/test_argus_devices.py tests/contract
#
# Exit code is non-zero if any gate fails; each gate's outcome is printed.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
PY="${PYTHON:-python}"

# The one environment-only unit failure that passes in CI (see docs/verify).
KNOWN_DESELECT="tests/unit/test_themis_execution.py::test_runner_caps_output_sanitizes_environment_and_cancels"

rc=0
step() {
  local name="$1"; shift
  printf '\n=== %s ===\n' "$name"
  if "$@"; then
    printf '[PASS] %s\n' "$name"
  else
    printf '[FAIL] %s\n' "$name"
    rc=1
  fi
}

step "ruff check"        "$PY" -m ruff check .
step "ruff format"       "$PY" -m ruff format --check .
step "mypy --strict"     "$PY" -m mypy --strict src/olympus

# i18n parity: every user-visible string has an Italian entry and no stale keys.
step "i18n parity" "$PY" - <<'PY'
import sys
from tests.unit.test_i18n import _translatable, PRODUCT_NAMES
from olympus.core.i18n import catalogue
it = set(catalogue("it"))
missing = sorted(_translatable() - it - PRODUCT_NAMES)
unused = sorted(it - _translatable() - PRODUCT_NAMES)
if missing:
    print("MISSING IT translations:", missing)
if unused:
    print("UNUSED catalogue keys:", unused)
sys.exit(1 if (missing or unused) else 0)
PY

# Generated docs site must be current (it inlines ROADMAP/README/verify notes).
step "docs site drift" "$PY" scripts/build_docs_site.py --check

# Secret scan on the staged + unstaged diff (never publish a credential).
# The pattern is assembled from fragments at run time so this scanner never
# flags its own source (its grep would otherwise match the literals below).
step "secret scan" bash -c '
  git add -A
  pat="AKIA""[A-Z0-9]{12}|BEGIN [A-Z ]*PRIVATE KEY|ghp""_[A-Za-z0-9]{20}|private""relay"
  hits=$(git diff --cached | grep "^+" | grep -Eic "$pat")
  git reset -q
  echo "secret hits: $hits"
  [ "$hits" = "0" ]
'

if [ "$#" -gt 0 ]; then
  step "pytest ($*)" "$PY" -m pytest -p no:cacheprovider -q --deselect "$KNOWN_DESELECT" "$@"
fi

printf '\n================ dev_gate: %s ================\n' \
  "$([ "$rc" = "0" ] && echo PASS || echo FAIL)"
exit "$rc"
