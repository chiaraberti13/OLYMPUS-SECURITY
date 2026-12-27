"""Write (or check) the API reference and the published surface, from the live routes (DOCS-2).

Usage:
    python scripts/generate_api_reference.py            # regenerate the doc
    python scripts/generate_api_reference.py --check    # fail if the doc is stale

The ``--check`` mode is the drift gate: it exits non-zero when the committed
reference no longer matches the live API surface, so documentation stays in step
with the code instead of silently drifting.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from olympus.api_reference import render_document
from olympus.themis.surface_contract import render_surface

_ROOT = Path(__file__).resolve().parents[1]
_DOC = _ROOT / "docs" / "api-reference.md"
_SURFACE = _ROOT / "docs" / "api-surface.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if docs/api-reference.md is out of date (no write).",
    )
    args = parser.parse_args()

    expected = render_document()
    if args.check:
        current = _DOC.read_text(encoding="utf-8") if _DOC.exists() else ""
        if current != expected:
            print(
                "docs/api-reference.md is stale; run "
                "`python scripts/generate_api_reference.py` to regenerate it.",
                file=sys.stderr,
            )
            return 1
        surface = _SURFACE.read_text(encoding="utf-8") if _SURFACE.exists() else ""
        if surface != render_surface():
            print("docs/api-surface.json is stale; regenerate it.", file=sys.stderr)
            return 1
        print("docs/api-reference.md and docs/api-surface.json are current.")
        return 0

    _DOC.write_text(expected, encoding="utf-8")
    _SURFACE.write_text(render_surface(), encoding="utf-8")
    print(f"Wrote {_DOC} and {_SURFACE}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
