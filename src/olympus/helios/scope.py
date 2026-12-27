"""Scope enforcement for authorized Helios network discovery."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from olympus.core.execution import StructuredAuditRecord, append_structured_audit
from olympus.core.scope_fields import check_scope_fields

#: An engagement authorizes a bounded port set; refuse an unbounded one.
MAX_ALLOWED_PORTS = 1024


class ScopeError(ValueError):
    """Raised for invalid scope configuration or targets."""


class OutOfScopeError(PermissionError):
    """Raised after an unauthorized target has been blocked and logged."""


@dataclass(frozen=True)
class ScopeDecision:
    """An authorized target address and the ports the engagement covers."""

    address: ipaddress.IPv4Address | ipaddress.IPv6Address
    #: ``None`` means the engagement did not restrict ports.
    allowed_ports: frozenset[int] | None = None

    def permits(self, port: int) -> bool:
        """Return whether the engagement authorizes probing ``port``."""
        return self.allowed_ports is None or port in self.allowed_ports

    def __str__(self) -> str:
        return str(self.address)


def _parse_allowed_ports(payload: Any) -> frozenset[int] | None:
    """Read the optional ``allowed_ports`` engagement restriction."""
    if not isinstance(payload, dict) or "allowed_ports" not in payload:
        return None
    raw = payload["allowed_ports"]
    if not isinstance(raw, list):
        raise ScopeError("allowed_ports must be a list of TCP port numbers")
    if not raw or len(raw) > MAX_ALLOWED_PORTS:
        raise ScopeError(f"allowed_ports must list 1 to {MAX_ALLOWED_PORTS} ports")
    ports: set[int] = set()
    for item in raw:
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
            raise ScopeError(f"allowed_ports entry is not a TCP port: {item!r}")
        ports.add(item)
    return frozenset(ports)


@dataclass(frozen=True)
class HeliosScope:
    """The networks and ports one engagement authorizes, minus its exclusions."""

    allowed: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    excluded: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    allowed_ports: frozenset[int] | None


def load_scope(scope_path: Path) -> HeliosScope:
    """Read and validate a Helios scope file."""
    try:
        payload: Any = json.loads(scope_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ScopeError("scope file must contain a JSON object")
        check_scope_fields(payload)
        if "allowed_networks" not in payload:
            raise ScopeError("scope file must define 'allowed_networks'")
        allowed, excluded = (
            tuple(ipaddress.ip_network(item, strict=False) for item in payload.get(name, []))
            for name in ("allowed_networks", "excluded_networks")
        )
    except ScopeError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise ScopeError(f"invalid scope file: {exc}") from exc
    return HeliosScope(allowed, excluded, _parse_allowed_ports(payload))


def enforce_scope(target: str, scope_path: Path, log_path: Path) -> ScopeDecision:
    """Return the authorized target decision, or block and audit the request."""
    scope = load_scope(scope_path)
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ScopeError(f"invalid target: {exc}") from exc
    # An exclusion always wins over a permission that covers the same address.
    ruled_out = any(address in network for network in scope.excluded)
    if not ruled_out and any(address in network for network in scope.allowed):
        return ScopeDecision(address, scope.allowed_ports)
    append_structured_audit(
        log_path,
        StructuredAuditRecord(
            timestamp=datetime.now(UTC).isoformat(),
            execution_id=str(uuid4()),
            action="helios.scope",
            outcome="blocked",
            target=str(address),
            metadata={"reason": "address_excluded" if ruled_out else "address_not_allowed"},
        ),
    )
    raise OutOfScopeError(str(address))


def audit_denied_ports(
    log_path: Path, address: str, denied: tuple[int, ...], execution_id: str
) -> None:
    """Record, once, the ports an engagement's ``allowed_ports`` refused."""
    if not denied:
        return
    append_structured_audit(
        log_path,
        StructuredAuditRecord(
            timestamp=datetime.now(UTC).isoformat(),
            execution_id=execution_id,
            action="helios.scope",
            outcome="blocked",
            target=address,
            metadata={
                "reason": "port_not_allowed",
                "ports": list(denied[:MAX_ALLOWED_PORTS]),
            },
        ),
    )
