"""The scope format of each module, in one place, over the modules' own readers.

Nothing here re-implements a scope rule: a file is valid when the module that
will enforce it can load it. This package only knows how to write such a file
from plain values and how to explain a mistake.
"""

from __future__ import annotations

import ipaddress
import json
import re
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from olympus.argus.accounts_scope import load_account_scope
from olympus.argus.ip_scope import load_ip_scope
from olympus.argus.mac_scope import load_mac_scope
from olympus.argus.phone_scope import load_phone_scope
from olympus.argus.scope import load_scope as load_argus_scope
from olympus.artemis.scope import validate_scope_file as load_artemis_scope
from olympus.core.fileio import read_regular_text
from olympus.core.i18n import msg
from olympus.core.scope_fields import check_scope_fields
from olympus.helios.attack_path import load_scope as _load_ad_scope_raw
from olympus.helios.scope import load_scope as load_helios_scope
from olympus.proteus.scope import load_scope as load_proteus_scope
from olympus.themis.application import load_scope as load_themis_scope

MAX_SCOPE_BYTES = 1_000_000
_HOSTNAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_-]+)*")


class ScopeDocumentError(ValueError):
    """Raised when a scope cannot be written or does not validate."""


def _hostname(value: str) -> str:
    name = value.strip().rstrip(".").lower()
    if not _HOSTNAME.fullmatch(name) or _network(name) is not None:
        raise ScopeDocumentError(
            msg("'%(value)s' is not a domain name; write it as example.com", value=value)
        )
    return name


def _network(value: str) -> str | None:
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    if network.prefixlen == 0:
        raise ScopeDocumentError(msg("'%(value)s' would authorize the whole Internet", value=value))
    return str(network)


def _required_network(value: str) -> str:
    network = _network(value)
    if network is None:
        raise ScopeDocumentError(
            msg(
                "'%(value)s' is not an IP address or network; write it as 192.0.2.10 or "
                "192.0.2.0/24",
                value=value,
            )
        )
    return network


def _domains(value: str) -> tuple[str, str]:
    return "domains", _hostname(value)


def _networks(value: str) -> tuple[str, str]:
    return "networks", _required_network(value)


def _themis(value: str) -> tuple[str, str]:
    if value.startswith("*."):
        return "allowed_domains", _hostname(value[2:])
    network = _network(value)
    if network is None:
        return "allowed_hosts", _hostname(value)
    if "/" in value:
        return "allowed_cidrs", network
    return "allowed_hosts", network.split("/", 1)[0]


def _artemis(value: str) -> tuple[str, str]:
    if "://" in value:
        return "allowed_origins", value.strip()
    if value.startswith("/"):
        return "allowed_path_prefixes", value.strip()
    network = _network(value)
    if network is None:
        raise ScopeDocumentError(
            msg(
                "'%(value)s' is not a site address (https://app.example.com), a path "
                "(/app) or an IP network (192.0.2.0/24)",
                value=value,
            )
        )
    return "allowed_ip_networks", network


def _proteus(value: str) -> tuple[str, str]:
    if "://" in value:
        return "allowed_landing_origins", value.strip()
    return "allowed_domains", _hostname(value)


@dataclass(frozen=True)
class ScopeKind:
    """How one module's scope file is written, recognised and loaded."""

    name: str
    commands: str
    load: Callable[[Path], object]
    #: Maps one ``--allow``/``--exclude`` value to ``(field, normalized value)``. A
    #: field without its ``allowed_``/``excluded_`` prefix accepts both options.
    classify: Callable[[str], tuple[str, str]]
    required: tuple[str, ...]
    example: tuple[str, ...]
    note: str = ""
    #: Kinds whose file is not the engagement-scoped ``allowed_``/``excluded_``
    #: shape build a document themselves from the authorized values. When set,
    #: :func:`build` delegates to it and skips the generic allow/exclude loop.
    build_document: Callable[
        [tuple[str, ...], tuple[str, ...], tuple[int, ...]], dict[str, Any]
    ] | (None) = None


def _plain(field: str) -> Callable[[str], tuple[str, str]]:
    return lambda value: (field, value.strip())


def _load_ad_scope(path: Path) -> object:
    """Load an AD attack-path scope through its own module reader."""
    return _load_ad_scope_raw(
        read_regular_text(path, max_bytes=MAX_SCOPE_BYTES, label="scope file")
    )


def _build_ad_document(
    allow: tuple[str, ...], exclude: tuple[str, ...], ports: tuple[int, ...]
) -> dict[str, Any]:
    """Build an ``olympus.helios-ad-scope`` document from the authorized domains.

    An AD attack-path scope is not engagement-scoped allow/exclude: it authorizes
    a set of AD domains and nothing else, so exclusions and ports do not apply.
    """
    if exclude:
        raise ScopeDocumentError(
            msg(
                "a helios-ad scope has no exclusions: authorize only the AD domains in scope, "
                "and a principal outside them is already out of scope"
            )
        )
    if ports:
        raise ScopeDocumentError(msg("--port applies only to a helios scope"))
    domains: list[str] = []
    for value in allow:
        _, hostname = _domains(value)
        if hostname not in domains:
            domains.append(hostname)
    if not domains:
        raise ScopeDocumentError(
            msg("nothing is authorized yet: %(needed)s missing", needed="an AD domain")
        )
    return {
        "schema_name": "olympus.helios-ad-scope",
        "schema_version": "1.0.0",
        "domains": domains,
    }


KINDS: dict[str, ScopeKind] = {
    kind.name: kind
    for kind in (
        ScopeKind(
            "argus",
            "olympus argus scan, dns, whois, web, fronting",
            load_argus_scope,
            _domains,
            ("allowed_domains",),
            ("example.com",),
            msg("Subdomains are included."),
        ),
        ScopeKind(
            "argus-ip",
            "olympus argus ip",
            load_ip_scope,
            _networks,
            ("allowed_networks",),
            ("192.0.2.0/24",),
        ),
        ScopeKind(
            "argus-phone",
            "olympus argus phone",
            load_phone_scope,
            _plain("prefixes"),
            ("allowed_prefixes",),
            ("+1650555",),
            msg("Numbers match by international prefix."),
        ),
        ScopeKind(
            "argus-accounts",
            "olympus argus accounts",
            load_account_scope,
            _plain("allowed_handles"),
            ("allowed_handles",),
            ("example_user",),
        ),
        ScopeKind(
            "argus-mac",
            "olympus argus mac",
            load_mac_scope,
            _plain("ouis"),
            ("allowed_ouis",),
            ("00:1A:2B",),
        ),
        ScopeKind(
            "helios",
            "olympus helios",
            load_helios_scope,
            _networks,
            ("allowed_networks",),
            ("192.0.2.0/24",),
            msg("Add --port to restrict which ports may be probed."),
        ),
        ScopeKind(
            "helios-ad",
            "olympus helios attack-paths",
            _load_ad_scope,
            _domains,
            ("domains",),
            ("corp.local",),
            msg("Authorizes the AD domains and their sub-domains; no exclusions."),
            build_document=_build_ad_document,
        ),
        ScopeKind(
            "artemis",
            "olympus artemis",
            load_artemis_scope,
            _artemis,
            ("allowed_origins", "allowed_ip_networks"),
            ("https://app.example.com", "192.0.2.0/24"),
            msg("The network must contain the addresses the site resolves to."),
        ),
        ScopeKind(
            "proteus",
            "olympus proteus",
            load_proteus_scope,
            _proteus,
            ("allowed_domains", "allowed_landing_origins"),
            ("example.com", "https://training.example.com"),
        ),
        ScopeKind(
            "themis",
            "olympus themis",
            load_themis_scope,
            _themis,
            (),
            ("app.example.com",),
            msg("A name authorizes that host only; write *.example.com to include subdomains."),
        ),
    )
}


def example_command(kind: ScopeKind) -> str:
    """Return an ``olympus scope init`` line that works for this kind."""
    values = " ".join(
        f"--allow '{value}'" if "*" in value else f"--allow {value}" for value in kind.example
    )
    return f"olympus scope init {kind.name} {values}"


def build(
    kind: ScopeKind,
    *,
    engagement: str,
    allow: Iterable[str],
    exclude: Iterable[str] = (),
    ports: Iterable[int] = (),
) -> str:
    """Return a validated scope document as JSON text."""
    if kind.build_document is not None:
        return _validated_json(
            kind.build_document(tuple(allow), tuple(exclude), tuple(ports)), kind
        )
    fields: dict[str, list[Any]] = {}
    for prefix, option, values in (
        ("allowed_", "--allow", allow),
        ("excluded_", "--exclude", exclude),
    ):
        for value in values:
            field, normalized = kind.classify(value)
            if not field.startswith("allowed_"):
                field = prefix + field
            elif prefix == "excluded_":
                raise ScopeDocumentError(
                    msg(
                        "a %(kind)s scope has no exclusions: %(option)s cannot be enforced; "
                        "authorize only what may be tested",
                        kind=kind.name,
                        option=option,
                    )
                )
            entries = fields.setdefault(field, [])
            if normalized not in entries:
                entries.append(normalized)
    port_list = sorted(set(ports))
    if port_list:
        if kind.name != "helios":
            raise ScopeDocumentError(msg("--port applies only to a helios scope"))
        fields["allowed_ports"] = port_list
    missing = [name for name in kind.required if name not in fields]
    if missing or not any(name.startswith("allowed_") for name in fields):
        needed = " and ".join(missing) or msg("a target")
        raise ScopeDocumentError(
            msg("nothing is authorized yet: %(needed)s missing", needed=needed)
        )
    document: dict[str, Any] = (
        {"schema_name": "olympus.themis-scope", "schema_version": "1.0.0"}
        if kind.name == "themis"
        else {"engagement": engagement}
    )
    document.update(fields)
    return _validated_json(document, kind)


def _validated_json(document: dict[str, Any], kind: ScopeKind) -> str:
    """Serialize a scope document and confirm its own module reader accepts it."""
    content = json.dumps(document, indent=2) + "\n"
    with tempfile.TemporaryDirectory(prefix="olympus-scope-") as directory:
        candidate = Path(directory) / "scope.json"
        candidate.write_text(content, encoding="utf-8")
        validate(candidate, kind)
    return content


def _read(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(read_regular_text(path, max_bytes=MAX_SCOPE_BYTES, label="scope file"))
    except FileNotFoundError as exc:
        raise ScopeDocumentError(msg("file not found: %(path)s", path=path)) from exc
    except json.JSONDecodeError as exc:
        raise ScopeDocumentError(
            msg(
                "not valid JSON at line %(lineno)s, column %(colno)s: %(msg)s",
                lineno=exc.lineno,
                colno=exc.colno,
                msg=exc.msg,
            )
        ) from exc
    except (OSError, ValueError) as exc:
        raise ScopeDocumentError(str(exc)) from exc
    if not isinstance(raw, dict):
        raise ScopeDocumentError(msg("the file must contain one JSON object: { ... }"))
    return raw


def matching_kinds(path: Path) -> list[ScopeKind]:
    """Return every module that can use this file as it is written."""
    document = _read(path)
    try:
        check_scope_fields(document)
    except ValueError as exc:
        raise ScopeDocumentError(str(exc)) from exc
    matches = []
    for kind in KINDS.values():
        try:
            validate(path, kind)
        except ScopeDocumentError:
            continue
        matches.append(kind)
    return matches


def validate(path: Path, kind: ScopeKind) -> None:
    """Raise :class:`ScopeDocumentError` unless ``kind`` can enforce this file."""
    document = _read(path)
    absent = [name for name in kind.required if not document.get(name)]
    if absent:
        raise ScopeDocumentError(
            msg(
                "a %(kind)s scope needs %(absent)s",
                kind=kind.name,
                absent=" and ".join(repr(name) for name in absent),
            )
        )
    problem = _problem(path, kind)
    if problem is not None:
        raise ScopeDocumentError(problem)


def _problem(path: Path, kind: ScopeKind) -> str | None:
    try:
        kind.load(path)
    except Exception as exc:  # each module raises its own scope error type
        return str(exc).replace(f" {path}", "")
    return None
