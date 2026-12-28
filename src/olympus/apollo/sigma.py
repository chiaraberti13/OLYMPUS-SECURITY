"""Import a faithful subset of Sigma rules into Apollo (§3.3).

Sigma (https://sigmahq.io) is the portable detection-rule format. Apollo's own
:class:`~olympus.apollo.rules.DetectionRule` evaluates *exact* field==value
conditions, which is a strict subset of what Sigma can express. This module
imports the rules that map faithfully onto that model and **refuses** — loudly,
with a reason — the ones that do not, rather than silently turning a
``|contains`` or a wildcard into a wrong exact match. It is the same
import-the-subset, refuse-the-rest discipline used for STIX/MISP.

To stay consistent with the project's deliberate avoidance of a YAML dependency
(see ``apollo.rules._parse_yaml``), Sigma YAML is read by a small, strict,
indentation-based parser here — it supports only plain/quoted scalars, block
maps and block sequences, rejects tabs, tags, anchors and flow collections, and
is bounded in size and depth. It is a parser for trusted-but-simple rule files,
not a general YAML engine.

Faithfully imported (Apollo rule contract ``1.1.0``):
* ``title`` -> title, ``level`` -> severity, ``logsource`` -> a sanitized
  ``event_type`` (product/service/category joined), ``tags`` of the form
  ``attack.tXXXX`` -> MITRE ATT&CK technique ids.
* a ``detection`` selection of ``field: value`` pairs, mapped to:
  - an exact single scalar -> an exact ``conditions`` entry (case-sensitive);
  - a ``|contains``/``|startswith``/``|endswith`` modifier -> a ``matchers``
    predicate with that operator (case-insensitive substring test);
  - a value list (an OR) -> a ``matchers`` predicate with multiple values;
  - a ``*``/``?`` wildcard value -> a ``matchers`` wildcard predicate;
* a ``condition`` that is one selection name, or an ``and`` of named selections
  (their fields must be disjoint), mapped to the AND of all their predicates.

Refused (:class:`SigmaImportError`), rather than silently mistranslated:
* ``or``/``not``/``1 of``/``all of``/aggregation in a ``condition``; a compound
  modifier chain (``field|contains|all``) or an unsupported modifier
  (``|re``/``|base64``/``|cidr``/...); a list that mixes wildcard and exact
  values; a field repeated across ``and``-ed selections.
"""

from __future__ import annotations

import re
from typing import Any

from olympus.apollo.rules import RULE_SCHEMA_NAME, RULE_SCHEMA_VERSION, DetectionRule

_MAX_LINES = 5_000
_MAX_INDENT_DEPTH = 16
_MAX_SCALAR = 4_096

#: Sigma level -> Olympus severity.
_LEVEL_TO_SEVERITY = {
    "informational": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

_ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_EVENT_TYPE_SANITIZE = re.compile(r"[^A-Za-z0-9_.-]+")


class SigmaImportError(ValueError):
    """Raised when a Sigma rule is malformed or outside the faithful subset."""


# --- A strict, bounded YAML-subset parser (no external dependency) ----------- #


def _scalar(raw: str) -> Any:
    text = raw.strip()
    if text in {"", "~", "null"}:
        return None
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1]
    if " #" in text:
        text = text.split(" #", 1)[0].rstrip()
    if len(text) > _MAX_SCALAR or any(ch in text for ch in "\r\x00"):
        raise SigmaImportError("Sigma scalar is too large or unsafe")
    if text.startswith(("!", "&", "*", "{", "[", "|", ">")):
        raise SigmaImportError(f"unsupported YAML construct: {text[:16]!r}")
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _prepare(text: str) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if "\t" in line:
            raise SigmaImportError(f"tabs are not allowed in Sigma YAML (line {number})")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        rows.append((indent, stripped))
    if len(rows) > _MAX_LINES:
        raise SigmaImportError("Sigma rule exceeds the line limit")
    return rows


def _parse_block(
    rows: list[tuple[int, str]], start: int, indent: int, depth: int
) -> tuple[Any, int]:
    if depth > _MAX_INDENT_DEPTH:
        raise SigmaImportError("Sigma nesting is too deep")
    is_list = rows[start][1].startswith("- ") or rows[start][1] == "-"
    return (
        _parse_sequence(rows, start, indent, depth)
        if is_list
        else _parse_mapping(rows, start, indent, depth)
    )


def _parse_mapping(
    rows: list[tuple[int, str]], start: int, indent: int, depth: int
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    index = start
    while index < len(rows):
        row_indent, content = rows[index]
        if row_indent < indent:
            break
        if row_indent > indent:
            raise SigmaImportError("invalid Sigma indentation")
        if ":" not in content:
            raise SigmaImportError(f"expected 'key: value' in Sigma mapping: {content[:32]!r}")
        key, _, rest = content.partition(":")
        key = key.strip()
        if key in mapping:
            raise SigmaImportError(f"duplicate Sigma key: {key!r}")
        rest = rest.strip()
        if rest:
            mapping[key] = _scalar(rest)
            index += 1
        else:
            if index + 1 >= len(rows) or rows[index + 1][0] <= indent:
                raise SigmaImportError(f"Sigma key {key!r} has no value")
            value, index = _parse_block(rows, index + 1, rows[index + 1][0], depth + 1)
            mapping[key] = value
    return mapping, index


def _parse_sequence(
    rows: list[tuple[int, str]], start: int, indent: int, depth: int
) -> tuple[list[Any], int]:
    items: list[Any] = []
    index = start
    while index < len(rows):
        row_indent, content = rows[index]
        if row_indent < indent:
            break
        if row_indent > indent or not (content == "-" or content.startswith("- ")):
            raise SigmaImportError("invalid Sigma sequence item")
        items.append(_scalar(content[2:] if content.startswith("- ") else ""))
        index += 1
    return items, index


def parse_sigma_yaml(text: str) -> dict[str, Any]:
    """Parse one Sigma document from the supported strict YAML subset."""
    rows = _prepare(text)
    if not rows:
        raise SigmaImportError("empty Sigma document")
    value, _ = _parse_block(rows, 0, rows[0][0], 0)
    if not isinstance(value, dict):
        raise SigmaImportError("Sigma document must be a mapping")
    return value


# --- Mapping the faithful subset onto an Apollo DetectionRule ---------------- #


def _event_type_from_logsource(logsource: Any) -> str:
    if not isinstance(logsource, dict):
        raise SigmaImportError("Sigma logsource must be a mapping")
    parts = [
        str(logsource[key])
        for key in ("product", "service", "category")
        if isinstance(logsource.get(key), str) and logsource[key]
    ]
    if not parts:
        raise SigmaImportError("Sigma logsource has no product/service/category")
    event_type = _EVENT_TYPE_SANITIZE.sub("_", ".".join(parts)).strip("._-")
    if not event_type:
        raise SigmaImportError("Sigma logsource does not yield a usable event_type")
    return event_type


def _techniques_from_tags(tags: Any) -> list[str]:
    if tags is None:
        return []
    if not isinstance(tags, list):
        raise SigmaImportError("Sigma tags must be a sequence")
    techniques: list[str] = []
    for tag in tags:
        match = _ATTACK_TAG.match(str(tag))
        if match:
            technique = match.group(1).upper()
            if technique not in techniques:
                techniques.append(technique)
    return techniques


_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith"}


def _split_field(field: str) -> tuple[str, str | None]:
    """Split ``Image|contains`` into ``("Image", "contains")``; refuse the rest."""
    if "|" not in field:
        return field, None
    name, _, tail = field.partition("|")
    modifiers = tail.split("|")
    if len(modifiers) != 1:
        raise SigmaImportError(f"compound field modifier not supported: {field!r}")
    modifier = modifiers[0].lower()
    if modifier not in _SUPPORTED_MODIFIERS:
        raise SigmaImportError(
            f"field modifier not supported: {field!r} "
            f"(only {'/'.join(sorted(_SUPPORTED_MODIFIERS))})"
        )
    return name, modifier


def _has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def _predicate(field: str, value: Any) -> tuple[str, str | None, list[str]]:
    """Return ``(name, op, values)``; ``op`` is ``None`` for an exact single scalar."""
    name, modifier = _split_field(field)
    if isinstance(value, dict):
        raise SigmaImportError(f"nested map not supported as a value for {field!r}")
    if value is None:
        raise SigmaImportError(f"empty value not supported for {field!r}")
    raw_values = value if isinstance(value, list) else [value]
    if not raw_values:
        raise SigmaImportError(f"empty value list for {field!r}")
    values = [str(item) for item in raw_values]
    wildcards = [_has_wildcard(item) for item in values]
    if modifier is not None:
        if any(wildcards):
            raise SigmaImportError(
                f"a wildcard inside a {modifier!r} value is not supported for {field!r}"
            )
        return name, modifier, values
    if any(wildcards):
        if not all(wildcards):
            raise SigmaImportError(
                f"a list mixing wildcard and exact values is not supported for {field!r}"
            )
        return name, "wildcard", values
    return name, ("equals" if len(values) > 1 else None), values


def _condition_selection_names(condition: str, known: set[str]) -> list[str]:
    """Parse a single name or an ``and`` of named selections; refuse other logic."""
    terms = condition.split()
    names: list[str] = []
    expect_name = True
    for term in terms:
        if expect_name:
            if term not in known:
                raise SigmaImportError(
                    f"unsupported condition term {term!r} "
                    "(only one selection name, or 'and' of named selections)"
                )
            if term in names:
                raise SigmaImportError(f"selection {term!r} is repeated in the condition")
            names.append(term)
        elif term != "and":
            raise SigmaImportError(
                f"unsupported condition operator {term!r} (no or/not/1 of/all of/aggregation)"
            )
        expect_name = not expect_name
    if expect_name or not names:
        raise SigmaImportError(f"malformed Sigma condition: {condition!r}")
    return names


def _predicates_from_detection(detection: Any) -> tuple[dict[str, str], list[dict[str, Any]]]:
    if not isinstance(detection, dict):
        raise SigmaImportError("Sigma detection must be a mapping")
    condition = detection.get("condition")
    selections = {key: value for key, value in detection.items() if key != "condition"}
    if not selections:
        raise SigmaImportError("Sigma detection has no selection")
    if not isinstance(condition, str) or not condition.strip():
        raise SigmaImportError("Sigma detection needs a string condition")
    names = _condition_selection_names(condition.strip(), set(selections))
    conditions: dict[str, str] = {}
    matchers: list[dict[str, Any]] = []
    seen_fields: set[str] = set()
    for name in names:
        selection = selections[name]
        if not isinstance(selection, dict):
            raise SigmaImportError(f"selection {name!r} must be a field:value mapping, not a list")
        if not selection:
            raise SigmaImportError(f"selection {name!r} has no fields")
        for field, value in selection.items():
            field_name, op, values = _predicate(field, value)
            if field_name in seen_fields:
                raise SigmaImportError(
                    f"field {field_name!r} appears more than once across the and-ed selections"
                )
            seen_fields.add(field_name)
            if op is None:
                conditions[field_name] = values[0]
            else:
                matchers.append({"field": field_name, "op": op, "values": values})
    if not conditions and not matchers:
        raise SigmaImportError("Sigma selection has no usable fields")
    return conditions, matchers


def _rule_id_from_sigma(document: dict[str, Any]) -> str:
    raw = str(document.get("id") or document.get("title") or "")
    slug = re.sub(r"[^A-Za-z0-9]+", "", raw).upper()[:40]
    return f"APL-SIGMA-{slug}" if slug else "APL-SIGMA-RULE"


def sigma_to_rule(text: str) -> DetectionRule:
    """Convert one Sigma rule (faithful subset) to an Apollo DetectionRule.

    Raises :class:`SigmaImportError` with a specific reason for anything outside
    the exact-match subset, so nothing is silently mistranslated.
    """
    document = parse_sigma_yaml(text)
    title = document.get("title")
    if not isinstance(title, str) or not title.strip():
        raise SigmaImportError("Sigma rule needs a non-empty title")
    level = str(document.get("level", "medium")).lower()
    severity = _LEVEL_TO_SEVERITY.get(level, "medium")
    conditions, matchers = _predicates_from_detection(document.get("detection"))
    payload = {
        "schema_name": RULE_SCHEMA_NAME,
        "schema_version": RULE_SCHEMA_VERSION,
        "rule_id": _rule_id_from_sigma(document),
        "title": title.strip(),
        "event_type": _event_type_from_logsource(document.get("logsource")),
        "conditions": conditions,
        "matchers": matchers,
        "severity": severity,
        "mitre_attack": _techniques_from_tags(document.get("tags")),
    }
    try:
        return DetectionRule.model_validate(payload)
    except ValueError as exc:
        raise SigmaImportError(f"converted rule failed Apollo validation: {exc}") from exc
