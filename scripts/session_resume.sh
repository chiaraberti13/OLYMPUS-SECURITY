#!/usr/bin/env bash
# Persistent resume point, printed at SessionStart (see .claude/settings.json).
#
# Read-only. It surfaces where the autonomous loop left off so a new session
# resumes from the critical path without re-deriving state from the chat.
# The single source of planning truth is docs/ROADMAP.md (AGENTS.md forbids
# parallel state files); this only *reads* it.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 0   # never block session start

echo "── OLYMPUS-SECURITY · punto di ripresa ─────────────────────────"
branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
echo "branch: $branch"
echo "ultimo commit: $(git log -1 --format='%h %s' 2>/dev/null)"
if git rev-parse --verify -q origin/main >/dev/null 2>&1; then
  echo "origin/main: $(git log -1 --format='%h %s' origin/main 2>/dev/null)"
fi

if [ -f docs/ROADMAP.md ]; then
  echo
  echo "Attività aperte P0/P1 (TODO/PARTIAL/READY_TO_CLOSE) da docs/ROADMAP.md:"
  grep -E '^\| \*\*[A-Z]+-[0-9]+\*\* \| (TODO|PARTIAL|READY_TO_CLOSE) · P[01]' docs/ROADMAP.md \
    | sed -E 's/^\| \*\*([A-Z]+-[0-9]+)\*\* \| ([A-Z_]+) · (P[0-9]).*/  - \1 [\2 \3]/' \
    | head -20
  echo
  echo "Regole: tranche verificata → push diretto su main (no PR, no force)."
  echo "Gate rapido: PYTHON=python bash scripts/dev_gate.sh <test target>"
fi
echo "────────────────────────────────────────────────────────────────"
exit 0
