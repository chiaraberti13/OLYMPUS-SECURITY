#!/usr/bin/env bash
# Canonical per-tranche verification mechanism for the autonomous loop.
#
# This is the single, discoverable entry point the multidisciplinary team runs
# to verify a tranche with REAL evidence before publishing to `main` (the owner
# mandate in CLAUDE.md / AGENTS.md: "esegui verifiche essenziali proporzionate
# alla modifica" and "la QA valuta le evidenze"). It wraps the deterministic
# static gate (scripts/dev_gate.sh: ruff, ruff format, mypy --strict, i18n
# parity, docs-site drift, secret scan) and then runs a pytest target set.
#
# Usage:
#   scripts/verify_tranche.sh                 # static gate + the fast unit+contract suite
#   scripts/verify_tranche.sh tests/unit/x.py # static gate + the given pytest targets
#
# It never runs a live/lab suite (those are opt-in, marked `live_lab`, and stay
# out of the default gate) and never a destructive step. Exit code is non-zero
# if any gate fails. This is the fast per-tranche gate, NOT the final release
# gate — that is `make check` (full coverage + mutation) plus CI.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
PY="${PYTHON:-python}"

# Default target set when the caller names none: the fast, deterministic suite
# the team runs on every tranche (unit + contract; no integration/live_lab).
if [ "$#" -gt 0 ]; then
  targets=("$@")
else
  targets=("tests/unit" "tests/contract")
fi

echo "── verify_tranche: static gate + pytest ${targets[*]} ──"
PYTHON="$PY" bash "$ROOT/scripts/dev_gate.sh" "${targets[@]}"
