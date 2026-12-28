"""Shared guard over the hand-written engagement scope files.

Each module owns its scope format, but they all share one failure mode: a field
the reader does not recognise is skipped. For ``allowed_*`` that only denies
work; for ``excluded_*`` it silently authorizes the very target the operator
ruled out. A field that looks like a permission or an exclusion must therefore
be one Olympus knows, and must be a list.
"""

from __future__ import annotations

import difflib
from collections.abc import Mapping

#: Every permission field read by at least one module. One file may serve several
#: modules, so a field that only another module uses is legitimate.
KNOWN_SCOPE_FIELDS = frozenset(
    {
        "allowed_asns",
        "allowed_cidrs",
        "allowed_domains",
        "allowed_handles",
        "allowed_hosts",
        "allowed_ip_networks",
        "allowed_landing_origins",
        "allowed_networks",
        "allowed_origins",
        "allowed_ouis",
        "allowed_path_prefixes",
        "allowed_ports",
        "allowed_prefixes",
        "excluded_asns",
        "excluded_domains",
        "excluded_networks",
        "excluded_ouis",
        "excluded_prefixes",
    }
)
_PERMISSION_PREFIXES = ("allow", "deny", "denied", "exclu", "exlu", "block", "forbid")


def check_scope_fields(document: Mapping[str, object]) -> None:
    """Raise ``ValueError`` for a permission field that would be silently ignored."""
    for name, value in document.items():
        if name in KNOWN_SCOPE_FIELDS:
            if not isinstance(value, list):
                raise ValueError(f"'{name}' must be a list, for example [\"...\"]")
            continue
        normalized = name.strip().lower().replace("-", "_")
        close = difflib.get_close_matches(normalized, sorted(KNOWN_SCOPE_FIELDS), n=1, cutoff=0.8)
        if close or normalized.startswith(_PERMISSION_PREFIXES):
            hint = f"; did you mean '{close[0]}'?" if close else ""
            raise ValueError(f"unknown field '{name}' would be ignored{hint}")
