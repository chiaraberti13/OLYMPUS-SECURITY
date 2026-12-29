"""Scope-gated Active Directory attack-path analysis (ROADMAP ``REDK-2``).

BloodHound-style reasoning over an **authorized** directory: given a collected
graph of principals (users, computers, groups) and the control relationships
between them, find the shortest privilege-escalation paths from an
attacker-controlled foothold to a high-value target (e.g. Domain Admins), rank
them by how short (and so how dangerous) they are, and point at the one
misconfiguration on each path worth cutting first.

This module is the **offline analysis core**, built in the OSINT-7 shape so the
live step is the only part left to the operator:

* Collection against a real directory (Impacket / NetExec / SharpHound-style) is
  an injected :class:`DirectoryCollector` port; the pure scope/parse/path logic is
  tested offline against a recorded **synthetic** dataset, with a thin live
  adapter at the edge (not in this module).
* Every principal is constrained to an explicit :class:`AttackPathScope` — the AD
  domains the engagement is authorized to assess. A principal outside those
  domains, and any edge touching it, is dropped, so a third party's directory is
  never analysed.
* :func:`assess_attack_paths` is **fail-closed**: it requires explicit
  authorization before a collector is ever called.

It reads no secret material: only principal identities and the *types* of control
edges are kept — never passwords, hashes or ticket material a collector might
carry. Output maps to the shared :class:`~olympus.core.models.Finding` contract,
so Vulcan correlation and reporting consume it with no new format.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import Field, field_validator

from olympus.core.enums import Severity, Source
from olympus.core.execution import ExecutionPolicy
from olympus.core.models import EngagementScopedModel, Finding

#: Honest statements about what this analysis is and is not.
LIMITATIONS = (
    "Authorized, scope-gated analysis of a collected directory snapshot: only "
    "principals inside the engagement's declared AD domains are analysed.",
    "A path is a *potential* privilege-escalation route derived from control "
    "edges, not proof it was or can be walked; it is a lead to review and fix.",
    "Point-in-time view of a collected snapshot; absence of a path is not proof "
    "none exists, and no secret material (passwords, hashes, tickets) is read.",
)

#: Recognised control edges, BloodHound-style. Every recognised edge is a possible
#: escalation step; an unrecognised type is dropped rather than invent a traversal.
#: ``_DANGEROUS_ACL`` are the misconfiguration edges (a grantable/removable right),
#: the first remediation target on a path; the rest are structural or lateral and
#: are not, on their own, a thing to "fix".
_DANGEROUS_ACL = frozenset(
    {
        "GenericAll",
        "GenericWrite",
        "WriteDacl",
        "WriteOwner",
        "Owns",
        "ForceChangePassword",
        "AddMember",
        "AllExtendedRights",
        "AddKeyCredentialLink",
    }
)
_STRUCTURAL = frozenset({"MemberOf"})
_LATERAL = frozenset({"AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM", "HasSession"})
_RECOGNISED_EDGES = _DANGEROUS_ACL | _STRUCTURAL | _LATERAL

_PRINCIPAL_TYPES = frozenset({"user", "computer", "group", "domain", "gpo", "ou", "container"})
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")

_MAX_ITEMS = 200_000
_MAX_PAYLOAD_BYTES = 50_000_000
#: Maximum JSON nesting accepted from a collected dataset, bounded before the
#: recursive decoder sees it (mirrors ``olympus.argus.devices``).
_MAX_JSON_DEPTH = 64


class AttackPathScopeError(ValueError):
    """Raised when a scope, a dataset or a recorded snapshot is unusable."""


class AttackPathScope(EngagementScopedModel):
    """The authorized boundary of an AD attack-path analysis.

    At least one AD domain must be declared. A principal is in scope when its
    domain equals an authorized domain or is a sub-domain of one.
    """

    schema_name: Literal["olympus.helios-ad-scope"] = "olympus.helios-ad-scope"
    schema_version: Literal["1.0.0"] = "1.0.0"
    domains: list[str] = Field(default_factory=list)

    @field_validator("domains")
    @classmethod
    def _validate_domains(cls, value: list[str]) -> list[str]:
        seen: dict[str, None] = {}
        for raw in value:
            item = raw.strip().lower().rstrip(".")
            if not item:
                continue
            if not _DOMAIN_RE.fullmatch(item):
                raise AttackPathScopeError(f"invalid domain: {raw!r}")
            seen.setdefault(item, None)
        return list(seen)

    def model_post_init(self, _context: object) -> None:
        if not self.domains:
            raise AttackPathScopeError("scope must declare at least one AD domain")

    def covers(self, domain: str) -> bool:
        domain = domain.strip().lower().rstrip(".")
        return bool(domain) and any(
            domain == authorized or domain.endswith(f".{authorized}") for authorized in self.domains
        )


class DirectoryCollector(Protocol):
    """Provider of a raw directory snapshot for the authorized domains."""

    def collect(self) -> str:
        """Return the raw snapshot body (e.g. a SharpHound-style JSON export)."""
        ...


@dataclass(frozen=True)
class Principal:
    """One AD node: identity and role only — never secret material."""

    id: str
    ptype: str
    name: str
    domain: str
    high_value: bool = False
    owned: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "type": self.ptype,
            "name": self.name,
            "domain": self.domain,
            "high_value": self.high_value,
            "owned": self.owned,
        }


@dataclass(frozen=True)
class AttackStep:
    """One edge on a path: controlling ``source`` reaches ``target`` via ``edge_type``."""

    source_id: str
    edge_type: str
    target_id: str

    @property
    def dangerous_acl(self) -> bool:
        return self.edge_type in _DANGEROUS_ACL

    def to_dict(self) -> dict[str, object]:
        return {"source": self.source_id, "edge": self.edge_type, "target": self.target_id}


@dataclass(frozen=True)
class AttackPath:
    """A shortest escalation route from an owned foothold to a high-value target."""

    start_id: str
    target_id: str
    steps: tuple[AttackStep, ...]

    @property
    def length(self) -> int:
        return len(self.steps)

    @property
    def severity(self) -> Severity:
        # Shorter paths are more dangerous: fewer conditions to chain.
        if self.length <= 1:
            return Severity.CRITICAL
        if self.length <= 3:
            return Severity.HIGH
        if self.length <= 5:
            return Severity.MEDIUM
        return Severity.LOW

    def remediation_step(self) -> AttackStep | None:
        """The first grantable/removable right on the path — the edge to cut first."""
        for step in self.steps:
            if step.dangerous_acl:
                return step
        return self.steps[0] if self.steps else None

    def to_dict(self) -> dict[str, object]:
        remediation = self.remediation_step()
        return {
            "start": self.start_id,
            "target": self.target_id,
            "length": self.length,
            "severity": self.severity.value,
            "steps": [step.to_dict() for step in self.steps],
            "remediation": remediation.to_dict() if remediation is not None else None,
        }


class DirectoryGraph:
    """A scoped directory snapshot: principals and recognised control edges."""

    def __init__(self) -> None:
        self._principals: dict[str, Principal] = {}
        self._edges: list[AttackStep] = []
        self._adjacency: dict[str, list[AttackStep]] = {}

    @property
    def principals(self) -> list[Principal]:
        return [self._principals[key] for key in sorted(self._principals)]

    @property
    def edges(self) -> list[AttackStep]:
        return sorted(self._edges, key=lambda e: (e.source_id, e.target_id, e.edge_type))

    def get(self, principal_id: str) -> Principal | None:
        return self._principals.get(principal_id)

    def add_principal(self, principal: Principal) -> None:
        self._principals[principal.id] = principal

    def add_edge(self, step: AttackStep) -> bool:
        """Add a recognised edge whose endpoints are both in scope; else drop it."""
        if step.edge_type not in _RECOGNISED_EDGES:
            return False
        if step.source_id not in self._principals or step.target_id not in self._principals:
            return False
        self._edges.append(step)
        self._adjacency.setdefault(step.source_id, []).append(step)
        return True

    def _neighbours(self, principal_id: str) -> list[AttackStep]:
        # Deterministic traversal order: by edge type then target.
        return sorted(
            self._adjacency.get(principal_id, ()), key=lambda e: (e.edge_type, e.target_id)
        )

    def shortest_path(self, start_id: str, target_id: str) -> tuple[AttackStep, ...] | None:
        """Return the shortest edge sequence ``start -> target`` (BFS), or ``None``."""
        if start_id == target_id:
            return ()
        visited = {start_id}
        queue: deque[tuple[str, tuple[AttackStep, ...]]] = deque([(start_id, ())])
        while queue:
            current, path = queue.popleft()
            for step in self._neighbours(current):
                if step.target_id in visited:
                    continue
                extended = (*path, step)
                if step.target_id == target_id:
                    return extended
                visited.add(step.target_id)
                queue.append((step.target_id, extended))
        return None

    def owned(self) -> list[Principal]:
        return [p for p in self.principals if p.owned]

    def high_value(self) -> list[Principal]:
        return [p for p in self.principals if p.high_value]


@dataclass(frozen=True)
class AttackPathRun:
    """The scoped outcome of an attack-path analysis."""

    paths: tuple[AttackPath, ...] = ()
    principals_in_scope: int = 0
    errors: tuple[tuple[str, str], ...] = ()

    @property
    def total(self) -> int:
        return len(self.paths)

    @property
    def critical(self) -> int:
        return sum(1 for p in self.paths if p.severity is Severity.CRITICAL)

    def manifest(self) -> dict[str, object]:
        return {
            "schema_name": "olympus.helios-attack-paths",
            "schema_version": "1.0.0",
            "principals_in_scope": self.principals_in_scope,
            "paths_found": self.total,
            "critical_paths": self.critical,
            "paths": [path.to_dict() for path in self.paths],
            "errors": [{"source": src, "error": err} for src, err in self.errors],
            "limitations": list(LIMITATIONS),
        }

    def findings(self, *, engagement_id: str | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for path in self.paths:
            remediation = path.remediation_step()
            evidence = [
                f"{step.source_id} -[{step.edge_type}]-> {step.target_id}" for step in path.steps
            ]
            if remediation is not None:
                # A grantable/removable right (dangerous ACL) is cut; a structural
                # or lateral edge is not a misconfiguration to "remove", so it is
                # phrased as the access to review/limit on this specific path.
                if remediation.dangerous_acl:
                    evidence.append(
                        f"remediation: remove {remediation.edge_type} "
                        f"{remediation.source_id} -> {remediation.target_id}"
                    )
                else:
                    evidence.append(
                        f"remediation: no grantable ACL on this path; review/limit "
                        f"{remediation.edge_type} {remediation.source_id} -> "
                        f"{remediation.target_id}"
                    )
            findings.append(
                Finding(
                    asset_id=path.target_id,
                    engagement_id=engagement_id,
                    source=Source.HELIOS,
                    title=f"Attack path to {path.target_id} ({path.length} step(s))",
                    severity=path.severity,
                    evidence=evidence,
                    tags=["attack-path", "active-directory"],
                )
            )
        return findings


def _guard_payload(payload: str) -> None:
    if len(payload.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise AttackPathScopeError("recorded snapshot exceeds the accepted size")
    _reject_deep_json(payload)


def _reject_deep_json(text: str) -> None:
    """Bound JSON nesting before the recursive decoder sees hostile input."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise AttackPathScopeError(
                    f"snapshot exceeds the {_MAX_JSON_DEPTH}-level JSON depth limit"
                )
        elif char in "]}":
            depth -= 1


def _bool(value: object) -> bool:
    return value is True


def parse_directory(scope: AttackPathScope, payload: str) -> DirectoryGraph:
    """Parse a collected directory snapshot, keeping only in-scope principals.

    Expected shape (SharpHound-ish, simplified)::

        {"principals": [{"id","type","name","domain","high_value","owned"}, ...],
         "edges": [{"source","target","type"}, ...]}

    A principal whose domain is not authorized is dropped; an edge is kept only
    when its type is recognised and both endpoints survived the scope filter.
    """
    _guard_payload(payload)
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise AttackPathScopeError("snapshot is not valid JSON") from exc
    if not isinstance(document, dict):
        raise AttackPathScopeError("snapshot must be a JSON object")

    graph = DirectoryGraph()
    raw_principals = document.get("principals", [])
    if not isinstance(raw_principals, list):
        raise AttackPathScopeError("snapshot 'principals' must be a JSON array")
    for record in raw_principals[:_MAX_ITEMS]:
        if not isinstance(record, dict):
            continue
        pid = record.get("id")
        domain = record.get("domain")
        ptype = record.get("type")
        if not isinstance(pid, str) or not isinstance(domain, str) or not isinstance(ptype, str):
            continue
        if ptype not in _PRINCIPAL_TYPES:
            continue
        if not scope.covers(domain):
            continue  # a third party's principal is never analysed
        name = record.get("name")
        graph.add_principal(
            Principal(
                id=pid,
                ptype=ptype,
                name=name if isinstance(name, str) else pid,
                domain=domain.strip().lower().rstrip("."),
                high_value=_bool(record.get("high_value")),
                owned=_bool(record.get("owned")),
            )
        )

    raw_edges = document.get("edges", [])
    if not isinstance(raw_edges, list):
        raise AttackPathScopeError("snapshot 'edges' must be a JSON array")
    for record in raw_edges[:_MAX_ITEMS]:
        if not isinstance(record, dict):
            continue
        source = record.get("source")
        target = record.get("target")
        edge_type = record.get("type")
        if not isinstance(source, str) or not isinstance(target, str):
            continue
        if not isinstance(edge_type, str):
            continue
        graph.add_edge(AttackStep(source_id=source, edge_type=edge_type, target_id=target))
    return graph


def find_attack_paths(graph: DirectoryGraph) -> tuple[AttackPath, ...]:
    """Find the shortest path from each owned foothold to each high-value target.

    One path per ``(owned, high_value)`` pair that is reachable, each the shortest
    such route. Results are ordered deterministically by ``(length, start,
    target)`` so the same snapshot always yields the same ranking.
    """
    paths: list[AttackPath] = []
    for start in graph.owned():
        for target in graph.high_value():
            if start.id == target.id:
                continue
            steps = graph.shortest_path(start.id, target.id)
            if steps is None or not steps:
                continue
            paths.append(AttackPath(start_id=start.id, target_id=target.id, steps=steps))
    paths.sort(key=lambda p: (p.length, p.start_id, p.target_id))
    return tuple(paths)


def assess_attack_paths(
    scope: AttackPathScope,
    *,
    collector: DirectoryCollector | None = None,
    authorized: bool,
    policy: ExecutionPolicy | None = None,
) -> AttackPathRun:
    """Run a scope-gated AD attack-path analysis, fail-closed without authorization."""
    effective = policy or ExecutionPolicy(authorized=authorized)
    effective.require_authorization("helios attack-path analysis")

    if collector is None:
        return AttackPathRun()
    try:
        payload = collector.collect()
    except AttackPathScopeError as exc:
        return AttackPathRun(errors=(("collector", str(exc)),))
    except Exception as exc:
        return AttackPathRun(errors=(("collector", f"collection failed: {exc}"),))

    # A collector *runtime* failure above is fail-soft (captured in errors). A
    # malformed/oversize/too-deep snapshot is an input-validation error, not a
    # transient fault, so parse_directory is allowed to raise AttackPathScopeError
    # to the caller (the CLI maps it to a usage exit, the Web analyzer catches it).
    graph = parse_directory(scope, payload)
    return AttackPathRun(
        paths=find_attack_paths(graph),
        principals_in_scope=len(graph.principals),
    )


def analyze_recorded(scope: AttackPathScope, payload: str) -> AttackPathRun:
    """Analyse a single recorded snapshot offline (for tests and the Web viewer)."""
    graph = parse_directory(scope, payload)
    return AttackPathRun(
        paths=find_attack_paths(graph),
        principals_in_scope=len(graph.principals),
    )


def load_scope(raw: str) -> AttackPathScope:
    """Parse and validate an :class:`AttackPathScope` from a JSON document."""
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AttackPathScopeError("scope is not valid JSON") from exc
    if not isinstance(document, dict):
        raise AttackPathScopeError("scope must be a JSON object")
    try:
        return AttackPathScope.model_validate(document)
    except AttackPathScopeError:
        raise
    except Exception as exc:
        raise AttackPathScopeError(f"invalid scope: {exc}") from exc


__all__ = [
    "LIMITATIONS",
    "AttackPath",
    "AttackPathRun",
    "AttackPathScope",
    "AttackPathScopeError",
    "AttackStep",
    "DirectoryCollector",
    "DirectoryGraph",
    "Principal",
    "analyze_recorded",
    "assess_attack_paths",
    "find_attack_paths",
    "load_scope",
    "parse_directory",
]
