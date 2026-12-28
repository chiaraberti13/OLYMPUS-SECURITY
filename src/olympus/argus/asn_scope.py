"""Scope enforcement for Argus ASN mapping (OSINT-5).

Mapping an ASN to its announced prefixes is passive, but it must still stay inside
the authorised perimeter. A dedicated ASN allowlist keeps this boundary separate
from the domain, IP, phone, account and OUI scopes, mirroring ``mac_scope``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from olympus.argus.asn import AsnParseError, normalize_asn
from olympus.core.scope_fields import check_scope_fields


class AsnScopeError(Exception):
    """Raised when an ASN scope file is missing, unreadable, or malformed."""


class AsnOutOfScopeError(Exception):
    """Raised when an ASN is not covered by the authorized allowlist."""

    def __init__(self, asn: str, scope_path: Path) -> None:
        super().__init__(f"{asn!r} is out of scope ({scope_path})")
        self.asn = asn
        self.scope_path = scope_path


@dataclass(frozen=True)
class AsnScope:
    """Authorized perimeter for ASN routing lookups."""

    engagement: str
    allowed_asns: tuple[str, ...]
    excluded_asns: tuple[str, ...] = ()

    def covers(self, asn: str) -> bool:
        """Return whether ``asn`` is allowed and not excluded."""
        try:
            normalized = normalize_asn(asn)
        except AsnParseError:
            return False
        return normalized in self.allowed_asns and normalized not in self.excluded_asns


def _parse_asns(values: object, field: str, path: Path) -> tuple[str, ...]:
    if not isinstance(values, list):
        raise AsnScopeError(f"ASN scope file {path}: '{field}' must be a list of AS numbers")
    try:
        return tuple(normalize_asn(str(value)) for value in values)
    except AsnParseError as exc:
        raise AsnScopeError(
            f"ASN scope file {path}: invalid AS number in '{field}' ({exc})"
        ) from exc


def load_asn_scope(path: Path) -> AsnScope:
    """Load and validate an engagement/ASN allowlist JSON file."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise AsnScopeError(f"ASN scope file not found: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise AsnScopeError(f"ASN scope file could not be read: {path} ({exc})") from exc

    if not isinstance(raw, dict):
        raise AsnScopeError(f"ASN scope file {path} must contain a JSON object")
    try:
        check_scope_fields(raw)
    except ValueError as exc:
        raise AsnScopeError(f"ASN scope file {path}: {exc}") from exc

    if "engagement" not in raw or "allowed_asns" not in raw:
        raise AsnScopeError(f"ASN scope file {path} must define 'engagement' and 'allowed_asns'")
    allowed = _parse_asns(raw["allowed_asns"], "allowed_asns", path)
    if not allowed:
        raise AsnScopeError(f"ASN scope file {path} defines no allowed_asns")
    excluded = _parse_asns(raw.get("excluded_asns", []), "excluded_asns", path)
    return AsnScope(engagement=str(raw["engagement"]), allowed_asns=allowed, excluded_asns=excluded)


def log_blocked_asn(asn: str, scope_path: Path, log_path: Path) -> None:
    """Append an audit record for a blocked ASN routing lookup."""
    entry = {
        "timestamp": datetime.now(UTC).isoformat(),
        "target": asn,
        "scope_file": str(scope_path),
        "action": "blocked_out_of_scope",
    }
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


def enforce_asn_scope(asn: str, scope_path: Path, log_path: Path) -> AsnScope:
    """Require the ASN in scope, auditing a refusal before any lookup."""
    scope = load_asn_scope(scope_path)
    if not scope.covers(asn):
        log_blocked_asn(asn, scope_path, log_path)
        raise AsnOutOfScopeError(asn, scope_path)
    return scope
