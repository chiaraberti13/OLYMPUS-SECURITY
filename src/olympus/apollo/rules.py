"""Strict detection rule loading and evaluation."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from olympus.core.contracts import validate_contract_header
from olympus.core.enums import Severity
from olympus.core.models import Event

RULE_SCHEMA_NAME = "olympus.apollo-rule"
RULE_SCHEMA_VERSION = "1.1.0"
DEFAULT_MAX_RULE_BYTES = 1_000_000
DEFAULT_MAX_RULES = 1_000
_CONDITION_KEY = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
MatchOperator = Literal["equals", "contains", "startswith", "endswith", "wildcard"]
try:
    _NOFOLLOW = os.O_NOFOLLOW
except AttributeError:  # pragma: no cover - Windows lacks this flag
    _NOFOLLOW = 0


class FieldMatch(BaseModel):
    """One non-exact field predicate: a Sigma modifier, value list or wildcard.

    ``conditions`` remains the exact, case-sensitive ``field == value`` core.
    A matcher widens that to the faithful Sigma string subset without ever
    guessing: ``equals`` keeps exact, case-sensitive equality (used for value
    lists, which OR their values); ``contains``/``startswith``/``endswith`` are
    case-insensitive substring tests (Sigma's default for those modifiers);
    ``wildcard`` compiles ``*``/``?`` to an anchored, case-insensitive pattern.
    A matcher matches an event when *any* of its values matches under ``op``.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    field: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    op: MatchOperator
    values: list[str] = Field(min_length=1, max_length=64)

    @field_validator("values")
    @classmethod
    def validate_values(cls, values: list[str]) -> list[str]:
        for value in values:
            if not value or len(value) > 4096 or any(ch in value for ch in "\r\n\x00"):
                raise ValueError("matcher values must be 1-4096 chars without newlines or NUL")
        if len(set(values)) != len(values):
            raise ValueError("matcher values must be unique")
        return values


class DetectionRule(BaseModel):
    """A minimal portable detection rule expressed as YAML-compatible JSON."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    schema_name: Literal["olympus.apollo-rule"] = "olympus.apollo-rule"
    schema_version: Literal["1.1.0"] = "1.1.0"
    rule_id: str = Field(pattern=r"^APL-[A-Z0-9-]+$", max_length=128)
    title: str = Field(min_length=1, max_length=255)
    event_type: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    conditions: dict[str, str] = Field(default_factory=dict, max_length=64)
    matchers: list[FieldMatch] = Field(default_factory=list, max_length=64)
    severity: Severity = Severity.MEDIUM
    mitre_attack: list[str] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def require_a_predicate(self) -> DetectionRule:
        """A rule that matched on event type alone would fire on everything."""
        if not self.conditions and not self.matchers:
            raise ValueError("a rule needs at least one entry in conditions or matchers")
        return self

    @field_validator("title")
    @classmethod
    def validate_title(cls, title: str) -> str:
        if any(character in title for character in "\r\n\x00"):
            raise ValueError("rule title must be one line without NUL")
        return title

    @field_validator("conditions")
    @classmethod
    def validate_conditions(cls, conditions: dict[str, str]) -> dict[str, str]:
        for key, value in conditions.items():
            if _CONDITION_KEY.fullmatch(key) is None:
                raise ValueError(f"invalid condition key: {key!r}")
            if (
                not value
                or len(value) > 4096
                or any(character in value for character in "\r\n\x00")
            ):
                raise ValueError(f"invalid condition value for {key!r}")
        return conditions

    @field_validator("mitre_attack")
    @classmethod
    def validate_mitre(cls, techniques: list[str]) -> list[str]:
        """Validate ATT&CK technique identifiers without external lookups."""
        if any(re.fullmatch(r"T\d{4}(?:\.\d{3})?", item) is None for item in techniques):
            raise ValueError("MITRE ATT&CK IDs must match T#### or T####.###")
        if len(set(techniques)) != len(techniques):
            raise ValueError("MITRE ATT&CK IDs must be unique")
        return techniques


def _plain_scalar(value: str, line_number: int) -> str:
    """Parse a deliberately small, non-executable YAML plain scalar."""
    scalar = value.strip()
    if not scalar or scalar.startswith(("!", "&", "*", "|", ">", "{", "[")):
        raise ValueError(f"unsupported YAML scalar on line {line_number}")
    if len(scalar) >= 2 and scalar[0] == scalar[-1] and scalar[0] in {'"', "'"}:
        return scalar[1:-1]
    if " #" in scalar:
        scalar = scalar.split(" #", 1)[0].rstrip()
    if len(scalar) > 4096 or any(character in scalar for character in "\r\n\x00"):
        raise ValueError(f"YAML scalar is too large or unsafe on line {line_number}")
    return scalar


def _parse_yaml(text: str) -> dict[str, Any]:
    """Parse the strict mapping/list subset used by portable Apollo rules."""
    payload: dict[str, Any] = {}
    section: str | None = None
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        if "\t" in raw_line:
            raise ValueError(f"tabs are not allowed in YAML on line {line_number}")
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indentation = len(raw_line) - len(raw_line.lstrip(" "))
        content = raw_line.strip()
        if indentation == 0:
            if ":" not in content:
                raise ValueError(f"expected key/value pair on line {line_number}")
            key, raw_value = content.split(":", 1)
            key = key.strip()
            if key in payload:
                raise ValueError(f"duplicate YAML key {key!r} on line {line_number}")
            if raw_value.strip():
                payload[key] = _plain_scalar(raw_value, line_number)
                section = None
            elif key == "conditions":
                payload[key] = {}
                section = key
            elif key == "mitre_attack":
                payload[key] = []
                section = key
            else:
                raise ValueError(f"unsupported nested YAML key {key!r}")
            continue
        if indentation != 2 or section is None:
            raise ValueError(f"invalid YAML indentation on line {line_number}")
        if section == "mitre_attack" and content.startswith("- "):
            payload[section].append(_plain_scalar(content[2:], line_number))
        elif section == "conditions" and ":" in content:
            key, raw_value = content.split(":", 1)
            if key.strip() in payload[section]:
                raise ValueError(f"duplicate condition on line {line_number}")
            payload[section][key.strip()] = _plain_scalar(raw_value, line_number)
        else:
            raise ValueError(f"invalid YAML collection item on line {line_number}")
    return payload


def _read_rule_text(path: Path, max_rule_bytes: int) -> str:
    if not 1 <= max_rule_bytes <= 10_000_000:
        raise ValueError("max_rule_bytes must be between 1 and 10000000")
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"rule path must be a regular non-symlink file: {path}")
    descriptor = os.open(path, os.O_RDONLY | _NOFOLLOW)
    with os.fdopen(descriptor, "rb") as handle:
        content = handle.read(max_rule_bytes + 1)
    if len(content) > max_rule_bytes:
        raise ValueError(f"rule file exceeds the {max_rule_bytes} byte limit: {path}")
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"rule file must be UTF-8 text: {path}") from exc


def _migrate_rule_document(payload: object) -> object:
    """Upgrade an older rule document to the current version, deterministically.

    A header-less rule is adopted at the current version (older packs predate
    the contract header). An explicit ``1.0.0`` rule is upgraded in place to
    ``1.1.0``: the only change is the version field, since ``matchers`` is a new
    optional list that an older rule simply omits. A partial or foreign header
    is left untouched so the strict header/model validation still rejects it.
    """
    if not isinstance(payload, dict):
        return payload
    if "schema_name" not in payload and "schema_version" not in payload:
        return {
            "schema_name": RULE_SCHEMA_NAME,
            "schema_version": RULE_SCHEMA_VERSION,
            **payload,
        }
    if payload.get("schema_name") == RULE_SCHEMA_NAME and payload.get("schema_version") == "1.0.0":
        upgraded = dict(payload)
        upgraded["schema_version"] = RULE_SCHEMA_VERSION
        return upgraded
    return payload


def load_rule(path: Path, *, max_rule_bytes: int = DEFAULT_MAX_RULE_BYTES) -> DetectionRule:
    """Safely load a strict Apollo YAML rule without constructors, tags or anchors."""
    text = _read_rule_text(path, max_rule_bytes)
    payload: object = json.loads(text) if text.lstrip().startswith("{") else _parse_yaml(text)
    payload = _migrate_rule_document(payload)
    if not isinstance(payload, dict):
        raise ValueError("rule document must be a mapping")
    validate_contract_header(
        payload, schema_name=RULE_SCHEMA_NAME, supported_version=RULE_SCHEMA_VERSION
    )
    return DetectionRule.model_validate(payload)


def load_rules(
    directory: Path,
    *,
    max_rules: int = DEFAULT_MAX_RULES,
    max_rule_bytes: int = DEFAULT_MAX_RULE_BYTES,
    progress_check: Callable[[], None] | None = None,
) -> list[DetectionRule]:
    """Load every ``*.yml``/``*.yaml`` rule in ``directory``, sorted by path."""
    if not 1 <= max_rules <= 10_000:
        raise ValueError("max_rules must be between 1 and 10000")
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"rules path must be a regular non-symlink directory: {directory}")
    paths = sorted(path for pattern in ("*.yml", "*.yaml") for path in directory.glob(pattern))
    if not paths:
        raise ValueError(f"rules directory contains no .yml/.yaml files: {directory}")
    if len(paths) > max_rules:
        raise ValueError(f"rules directory exceeds the {max_rules} rule limit")
    rules: list[DetectionRule] = []
    for path in paths:
        if progress_check is not None:
            progress_check()
        rules.append(load_rule(path, max_rule_bytes=max_rule_bytes))
    seen: set[str] = set()
    for rule in rules:
        if rule.rule_id in seen:
            raise ValueError(f"duplicate rule_id in {directory}: {rule.rule_id}")
        seen.add(rule.rule_id)
    return rules


@lru_cache(maxsize=1024)
def _wildcard_regex(pattern: str) -> re.Pattern[str]:
    """Compile a Sigma wildcard value to an anchored, case-insensitive pattern.

    Only ``*`` (any run) and ``?`` (one character) are special; every other
    character is escaped, so the pattern can never smuggle regex metacharacters.
    """
    compiled = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.compile(compiled, re.IGNORECASE | re.DOTALL)


def _value_matches(op: MatchOperator, actual: str, value: str) -> bool:
    if op == "equals":
        return actual == value
    if op == "wildcard":
        return _wildcard_regex(value).fullmatch(actual) is not None
    folded_actual, folded_value = actual.casefold(), value.casefold()
    if op == "contains":
        return folded_value in folded_actual
    if op == "startswith":
        return folded_actual.startswith(folded_value)
    return folded_actual.endswith(folded_value)


def matches(rule: DetectionRule, event: Event) -> bool:
    """Evaluate exact conditions plus any widened field matchers, deterministically."""
    if event.event_type != rule.event_type:
        return False
    if not all(event.attributes.get(key) == value for key, value in rule.conditions.items()):
        return False
    for matcher in rule.matchers:
        actual = event.attributes.get(matcher.field)
        if not isinstance(actual, str):
            return False
        if not any(_value_matches(matcher.op, actual, value) for value in matcher.values):
            return False
    return True
