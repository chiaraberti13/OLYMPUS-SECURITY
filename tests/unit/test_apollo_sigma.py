"""Faithful-subset Sigma rule import into Apollo (§3.3).

No YAML dependency is added: a small strict indentation parser reads the subset.
These tests confirm a valid rule converts, that everything outside the
exact-match subset is refused with a reason, and the CLI writes an Apollo rule.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.apollo.rules import DetectionRule, load_rule
from olympus.apollo.sigma import SigmaImportError, parse_sigma_yaml, sigma_to_rule
from olympus.cli import app

runner = CliRunner()

_VALID = """title: Suspicious PowerShell
id: 1234abcd-0000-1111-2222-333344445555
status: experimental
level: high
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image: powershell.exe
        User: SYSTEM
    condition: selection
tags:
    - attack.t1059.001
    - attack.execution
"""


def test_valid_sigma_converts_to_an_apollo_rule() -> None:
    rule = sigma_to_rule(_VALID)
    assert isinstance(rule, DetectionRule)
    assert rule.event_type == "windows.process_creation"
    assert rule.severity.value == "high"
    assert rule.conditions == {"Image": "powershell.exe", "User": "SYSTEM"}
    assert rule.mitre_attack == ["T1059.001"]
    assert rule.rule_id.startswith("APL-SIGMA-")


def test_parser_rejects_tabs_and_flow_collections() -> None:
    with pytest.raises(SigmaImportError, match="tabs"):
        parse_sigma_yaml("title:\tx\n")
    with pytest.raises(SigmaImportError, match="unsupported YAML construct"):
        parse_sigma_yaml("detection: {selection: x}\n")


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image: a.exe\n    filter:\n        User: s\n"
            "    condition: selection or filter\n",
            "unsupported condition",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image: a.exe\n    filter:\n        User: s\n"
            "    condition: selection and not filter\n",
            "unsupported condition",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        CommandLine|contains|all: whoami\n    condition: selection\n",
            "compound field modifier",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        CommandLine|re: whoami\n    condition: selection\n",
            "field modifier not supported",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image:\n            - a.exe\n            - 'b*.exe'\n"
            "    condition: selection\n",
            "mixing wildcard and exact",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        CommandLine|contains: 'who*mi'\n    condition: selection\n",
            "wildcard inside",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    sel1:\n        Image: a.exe\n    sel2:\n        Image: b.exe\n"
            "    condition: sel1 and sel2\n",
            "more than once across",
        ),
        (
            "title: x\ndetection:\n    selection:\n        Image: a.exe\n"
            "    condition: selection\n",
            "logsource",
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image:\n            sub: nested\n"
            "    condition: selection\n",
            "nested map",
        ),
    ],
)
def test_unfaithful_sigma_is_refused_with_a_reason(document: str, expected: str) -> None:
    with pytest.raises(SigmaImportError, match=expected):
        sigma_to_rule(document)


@pytest.mark.parametrize(
    ("document", "field", "op", "values"),
    [
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        CommandLine|contains: mimikatz\n    condition: selection\n",
            "CommandLine",
            "contains",
            ["mimikatz"],
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image|endswith: \\powershell.exe\n    condition: selection\n",
            "Image",
            "endswith",
            ["\\powershell.exe"],
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image:\n            - a.exe\n            - b.exe\n"
            "    condition: selection\n",
            "Image",
            "equals",
            ["a.exe", "b.exe"],
        ),
        (
            "title: x\nlogsource:\n    product: windows\ndetection:\n"
            "    selection:\n        Image: 'C:\\Users\\*\\evil.exe'\n    condition: selection\n",
            "Image",
            "wildcard",
            ["C:\\Users\\*\\evil.exe"],
        ),
    ],
)
def test_widened_subset_converts_to_matchers(
    document: str, field: str, op: str, values: list[str]
) -> None:
    rule = sigma_to_rule(document)
    assert rule.conditions == {}
    assert len(rule.matchers) == 1
    matcher = rule.matchers[0]
    assert matcher.field == field
    assert matcher.op == op
    assert matcher.values == values


def test_multi_selection_and_merges_disjoint_fields() -> None:
    document = (
        "title: x\nlogsource:\n    product: windows\n    service: sysmon\ndetection:\n"
        "    image:\n        Image: powershell.exe\n"
        "    cmd:\n        CommandLine|contains: encoded\n"
        "    condition: image and cmd\n"
    )
    rule = sigma_to_rule(document)
    assert rule.conditions == {"Image": "powershell.exe"}
    assert [(m.field, m.op, m.values) for m in rule.matchers] == [
        ("CommandLine", "contains", ["encoded"])
    ]


def test_converted_matcher_rule_evaluates_against_telemetry() -> None:
    from olympus.apollo.engine import evaluate
    from olympus.core.enums import Source
    from olympus.core.models import Event

    document = (
        "title: Encoded command\nlogsource:\n    product: windows\n    service: sysmon\n"
        "detection:\n    selection:\n        CommandLine|contains: -enc\n"
        "    condition: selection\nlevel: high\ntags:\n    - attack.t1059.001\n"
    )
    rule = sigma_to_rule(document)
    hit = Event(
        event_type="windows.sysmon",
        source=Source.APOLLO,
        attributes={"CommandLine": "powershell.exe -EncodedCommand ZQBjAGgA"},
    )
    miss = Event(
        event_type="windows.sysmon",
        source=Source.APOLLO,
        attributes={"CommandLine": "powershell.exe -File run.ps1"},
    )
    assert len(evaluate([rule], hit)) == 1
    assert evaluate([rule], miss) == []


def test_cli_sigma_import_writes_a_loadable_apollo_rule(tmp_path: Path) -> None:
    sigma = tmp_path / "rule.yml"
    sigma.write_text(_VALID, encoding="utf-8")
    output = tmp_path / "apollo-rule.json"

    result = runner.invoke(app, ["apollo", "sigma-import", str(sigma), "--output", str(output)])
    assert result.exit_code == 0, result.output

    import stat

    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    # The written rule loads back through Apollo's own strict loader.
    rule = load_rule(output)
    assert rule.conditions == {"Image": "powershell.exe", "User": "SYSTEM"}

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["schema_name"] == "olympus.apollo-rule"


def test_cli_sigma_import_reports_an_unsupported_rule(tmp_path: Path) -> None:
    sigma = tmp_path / "rule.yml"
    sigma.write_text(
        "title: x\nlogsource:\n    product: windows\ndetection:\n"
        "    selection:\n        Image: a.exe\n    filter:\n        User: s\n"
        "    condition: selection or filter\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        app, ["apollo", "sigma-import", str(sigma), "--output", str(tmp_path / "out.json")]
    )
    assert result.exit_code == 2
    assert "unsupported condition operator" in result.output


# A realistic SigmaHQ-style corpus: a mix of rules that fall inside Apollo's
# faithful subset (exact match, single modifiers, value lists, wildcards and an
# ``and`` of disjoint selections) and rules that use features still outside it.
# The importer must convert the faithful ones (with correct event_type, severity
# and ATT&CK technique extraction) and refuse the rest with a specific reason,
# never silently mistranslating a compound modifier, mixed list or or/not logic.
_CORPUS_FAITHFUL: list[tuple[str, str, str, list[str]]] = [
    (
        """title: WMI Process Creation
id: aa
level: medium
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        ParentImage: wmiprvse.exe
    condition: selection
tags:
    - attack.t1047
""",
        "windows.process_creation",
        "medium",
        ["T1047"],
    ),
    (
        """title: Linux Shell From Web Server
id: bb
level: critical
logsource:
    product: linux
    service: auditd
detection:
    sel:
        comm: bash
        parent: nginx
    condition: sel
tags:
    - attack.t1059.004
""",
        "linux.auditd",
        "critical",
        ["T1059.004"],
    ),
]

_CORPUS_REFUSED: list[tuple[str, str]] = [
    (
        """title: Or logic
logsource:
    product: windows
detection:
    selection:
        Image: a.exe
    filter:
        User: SYSTEM
    condition: selection or filter
""",
        "unsupported condition operator",
    ),
    (
        """title: Compound modifier
logsource:
    product: windows
detection:
    selection:
        CommandLine|contains|all: mimikatz
    condition: selection
""",
        "compound field modifier",
    ),
    (
        """title: Unsupported regex modifier
logsource:
    product: windows
detection:
    selection:
        CommandLine|re: ^whoami$
    condition: selection
""",
        "field modifier not supported",
    ),
    (
        """title: Mixed wildcard and exact list
logsource:
    product: windows
detection:
    selection:
        Image:
            - a.exe
            - 'b*.exe'
    condition: selection
""",
        "mixing wildcard and exact",
    ),
]


@pytest.mark.parametrize(("document", "event_type", "severity", "techniques"), _CORPUS_FAITHFUL)
def test_corpus_faithful_rules_convert(
    document: str, event_type: str, severity: str, techniques: list[str]
) -> None:
    rule = sigma_to_rule(document)
    assert rule.event_type == event_type
    assert rule.severity.value == severity
    assert rule.mitre_attack == techniques


@pytest.mark.parametrize(("document", "reason"), _CORPUS_REFUSED)
def test_corpus_unsupported_rules_are_refused(document: str, reason: str) -> None:
    with pytest.raises(SigmaImportError, match=reason):
        sigma_to_rule(document)


def test_corpus_attack_coverage_is_the_union_of_faithful_rules() -> None:
    covered: set[str] = set()
    for document, _event_type, _severity, _techniques in _CORPUS_FAITHFUL:
        covered.update(sigma_to_rule(document).mitre_attack)
    assert covered == {"T1047", "T1059.004"}
